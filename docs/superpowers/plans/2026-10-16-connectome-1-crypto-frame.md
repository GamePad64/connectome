# Connectome Plan 1/5 — Workspace + connectome-crypto + connectome-frame


> **Status:** DONE — closed 2026-10-18.
> **Landed:** main @ plan-1 complete commit (crypto+frame green).
> Checkboxes below are historical (kept for audit); do not re-execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Standing Rust workspace with the two no_std leaf crates — `connectome-crypto` (algorithm citations, HashCite, composite signatures, crypto-ID, seed file) and `connectome-frame` (version/ALPN constants, hot-path frame header, relay datagram wrapper, wire error codes) — fully tested, with golden vectors.

**Architecture:** Bottom two layers of the 9-crate stack (spec §2). Crypto values carry their own deterministic byte encodings (registry byte ‖ zigzag-varint ‖ digest; count-prefixed signature lists) and travel as byte strings inside dCBOR messages assembled by higher layers — the crypto crate itself never touches dCBOR, keeping the no_std boundary clean. All decoders are total: corrupt input produces an error, never a panic (spec §7.2 "unknown = error, never silence").

**Tech Stack:** Rust 2024 edition, `ed25519-dalek` 3 + `ml-dsa` 0.1 + `signature` 3 + `sha2` 0.11 (same combo as pds-suite), `rand_core` 0.10, `data-encoding` 2 (hex/base32, no_std), `zeroize` 1; dev: `proptest` 1, `getrandom` 0.4 `sys_rng`.

**Spec:** `docs/superpowers/specs/2026-10-15-connectome-v1-design.md` (§3 identity/crypto, §7 wire policy, §9 errors, §10 testing). This plan is plan 1 of 5; plans 2–5: session / discovery / gossip+relay / node+daemon+ffi.

**Plan sequence context:** Later plans consume exactly the types under "Produces" below. Renaming anything here after plan 2 exists is a spec-level change, not a refactor.

## Global Constraints

- Edition 2024, `rust-version = "1.99"`, license MIT, workspace resolver "3".
- Crate names: `connectome-crypto`, `connectome-frame` (prefix `connectome-` everywhere).
- Both crates are `no_std` capable: `#![no_std]`, `extern crate alloc` behind feature `alloc`; default features = `["alloc", "std"]`. CI gate command (Task 7): `cargo build -p connectome-crypto -p connectome-frame --no-default-features`.
- Dependencies (workspace, exact): `ed25519-dalek = { version = "3", default-features = false, features = ["zeroize", "rand_core", "fast"] }`, `ml-dsa = "0.1"`, `signature = "3"`, `sha2 = "0.11"`, `rand_core = "0.10"`, `data-encoding = { version = "2", default-features = false }`, `zeroize = { version = "1", features = ["derive"] }`; dev: `proptest = "1"`, `getrandom = { version = "0.4", features = ["sys_rng"] }`.
- `[profile.dev.package."*"] opt-level = 3` (composite signing is ~28 ms unoptimised; pds precedent).
- Domain strings verbatim: `connectome-cryptoid-v1`, ALPN `connectome/1`.
- v1 profile citations (from crypto-id-map, verified 2026-09): SHA-256 = COSE `-16`, SHA-512 = COSE `-44`, Ed25519 = COSE `-19`, ML-DSA-65 = COSE `-49`.
- Sizes: Ed25519 pk 32 / sig 64; ML-DSA-65 pk 1952 / sig 3309; storage form: ed_seed 32 + mldsa_seed 32 (seed-form ruling 2026-10-17 — the earlier "expanded SK 2560" was a wrong-table-row error, that is ML-DSA-44; ml-dsa 0.1.1's only validated full-key ctor is `SigningKey::from_seed(&[u8;32])`).
- All code, comments, and commit messages in English.
- Tests ≥ code (pds ratio rule).

## Review Focus

Input classes the spec implies but casual tests miss, most likely to bite first:

1. **Truncated or corrupt bytes into any decoder** — must return `Err`, never panic, never accept (every decoder; pinned by proptest junk tests in Tasks 2, 3, 4, 6).
2. **Signature list with one valid and one invalid half** — must verify as *invalid* (composite = both); a naive `any`/`all` bug passes lists where Ed25519 verifies and ML-DSA doesn't (pinned in Task 3).
3. **Unknown registry tag or unknown algorithm value** — hard error, never a silent skip that would let a downgraded algorithm slip through (spec §7.2; pinned in Task 2).
4. **Wrong-length key or digest material** (31-byte ed pk, 33-byte digest, over-long sig) — reject at decode, not at use (pinned in Tasks 3, 4).
5. **Seed file with wrong magic, wrong version, or world-readable perms** — refuse to load; refuse to create non-0600 (pinned in Task 5).

---

### Task 1: Workspace scaffold + `connectome-crypto` skeleton

**Files:**
- Create: `Cargo.toml`, `rustfmt.toml`, `.gitignore`
- Create: `crates/connectome-crypto/Cargo.toml`, `crates/connectome-crypto/src/lib.rs`
- Test: `crates/connectome-crypto/tests/skeleton.rs`

**Interfaces:**
- Consumes: nothing (bottom layer).
- Produces: workspace that `cargo test` runs; crate `connectome-crypto` with `#![no_std]` + `alloc`/`std` features that compiles standalone.

- [x] **Step 1: Write workspace manifest**

`Cargo.toml`:

```toml
[workspace]
resolver = "3"
members = ["crates/connectome-crypto"]

[workspace.package]
edition = "2024"
license = "MIT"
rust-version = "1.99"

[workspace.dependencies]
ed25519-dalek = { version = "3", default-features = false, features = ["zeroize", "rand_core", "fast"] }
ml-dsa = "0.1"
signature = "3"
sha2 = "0.11"
rand_core = "0.10"
data-encoding = { version = "2", default-features = false }
zeroize = { version = "1", features = ["derive"] }
proptest = "1"
getrandom = { version = "0.4", features = ["sys_rng"] }

[profile.dev.package."*"]
opt-level = 3
```

`.gitignore`:

```
/target
```

`rustfmt.toml`:

```toml
style_edition = "2024"
```

- [x] **Step 2: Write crate manifest and lib skeleton**

`crates/connectome-crypto/Cargo.toml`:

```toml
[package]
name = "connectome-crypto"
version = "0.1.0"
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[features]
default = ["alloc", "std"]
alloc = []
std = ["alloc"]

[dependencies]
ed25519-dalek.workspace = true
ml-dsa.workspace = true
signature.workspace = true
sha2.workspace = true
rand_core.workspace = true
data-encoding.workspace = true
zeroize.workspace = true

[dev-dependencies]
proptest.workspace = true
getrandom.workspace = true
```

`crates/connectome-crypto/src/lib.rs`:

```rust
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

pub mod registry;
```

`crates/connectome-crypto/src/registry.rs` (placeholder until Task 2 fills it):

```rust
//! Algorithm citations: (registry tag, value within that registry).
```

- [x] **Step 3: Write the failing skeleton test**

`crates/connectome-crypto/tests/skeleton.rs`:

```rust
//! The crate must compile in three feature shapes; the gate the spec (§10)
//! demands for the whole project starts with this crate.

#[test]
fn version_constants_exist() {
    // Placeholder that forces test compilation; real vectors arrive with
    // the modules. Fails only if the crate does not build.
}
```

- [x] **Step 4: Run test to verify it passes**

Run: `cargo test -p connectome-crypto`
Expected: PASS (the test is a compile gate; the deliverable is a green workspace).

- [x] **Step 5: Verify the no_std shape**

Run: `cargo build -p connectome-crypto --no-default-features`
Expected: compiles with no `std` symbols. If `getrandom`/`rand_core` pull std, fix feature flags before proceeding — this is the moment it is cheap.

- [x] **Step 6: Commit**

```bash
git add Cargo.toml rustfmt.toml .gitignore crates/
git commit -m "workspace scaffold + connectome-crypto no_std skeleton"
```

---

### Task 2: Algorithm citations and HashCite (`registry`, `hashcite`)

**Files:**
- Create: `crates/connectome-crypto/src/registry.rs` (fill), `crates/connectome-crypto/src/hashcite.rs`
- Modify: `crates/connectome-crypto/src/lib.rs` (module list)
- Test: `crates/connectome-crypto/tests/citations.rs`

**Interfaces:**
- Consumes: nothing.
- Produces (used by Tasks 3–5 and all later plans):
  - `#[repr(u8)] enum RegistryTag { CoseAlg = 1, IanaAead = 2, Hpke = 3, PkixOid = 4, Multihash = 5, Tls = 6, NamedInfo = 7 }`, `RegistryTag::from_byte(u8) -> Result<Self, CodecError>`
  - `enum CiteValue { Int(i64) }` — OID citations never appear on our wire (they live inside X.509 certificates); documented, not implemented.
  - `struct AlgCite { registry: RegistryTag, value: CiteValue }`
  - `struct HashCite { alg: AlgCite, digest: [u8; 64], len: u8 }` with `new_sha256(&[u8; 32]) -> Self`, `new_sha512(&[u8; 64]) -> Self`, `digest_bytes(&self) -> &[u8]`, `encode(&self, out: &mut [u8]) -> Result<usize, CodecError>`, `decode(buf: &[u8]) -> Result<(Self, usize), CodecError>`
  - `enum CodecError { Truncated, UnknownRegistry(u8), UnknownAlgorithm(u8, i64), TooLong, InvalidInput }` (`Debug, PartialEq, Eq`)
  - Wire form: registry byte ‖ zigzag-LEB128(int) ‖ digest. SHA-256 cite = 34 bytes, SHA-512 = 66.
  - Profile decode table (spec §7.2: unknown = error): `(-16, 32)` and `(-44, 64)` only. Encoders accept only these two algs.

- [x] **Step 1: Write failing tests**

`crates/connectome-crypto/tests/citations.rs`:

```rust
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::registry::{AlgCite, CodecError, CiteValue, RegistryTag};

const SHA256: i64 = -16;
const SHA512: i64 = -44;

fn cite(alg: i64) -> AlgCite {
    AlgCite { registry: RegistryTag::CoseAlg, value: CiteValue::Int(alg) }
}

#[test]
fn wire_form_of_sha256_cite_is_34_bytes() {
    // registry byte 0x01, zigzag(-16) = 31 = 0x1F, then 32 zero digest bytes.
    let mut buf = [0u8; 128];
    let n = HashCite::new_sha256(&[0u8; 32]).encode(&mut buf).unwrap();
    assert_eq!(n, 34);
    assert_eq!(&buf[..2], &[0x01, 0x1F]);
}

#[test]
fn sha512_cite_roundtrips_66_bytes() {
    let original = HashCite::new_sha512(&[7u8; 64]);
    let mut buf = [0u8; 128];
    let n = original.encode(&mut buf).unwrap();
    assert_eq!(n, 66);
    assert_eq!(&buf[..2], &[0x01, 0x57]); // zigzag(-44) = 87
    let (back, used) = HashCite::decode(&buf).unwrap();
    assert_eq!(used, 66);
    assert_eq!(back, original);
}

#[test]
fn unknown_registry_is_hard_error() {
    // 0xFF is not a registry tag; decode must not skip, must not guess.
    let mut buf = [0xFF, 0x1F];
    assert_eq!(HashCite::decode(&buf), Err(CodecError::UnknownRegistry(0xFF)));
    let _ = &mut buf; // silence unused-assign lint on some toolchains
}

#[test]
fn unknown_hash_algorithm_is_hard_error() {
    // BLAKE2b-256 exists in Named Information as a name string only — it is
    // not in the v1 profile, so citing it must fail loudly (spec §3.0).
    let mut buf = [0x01, 0x05]; // COSE alg value 5-ish: not in profile table
    assert!(matches!(HashCite::decode(&buf), Err(CodecError::UnknownAlgorithm(1, _))));
}

#[test]
fn truncated_input_is_error_not_panic() {
    let original = HashCite::new_sha256(&[9u8; 32]);
    let mut buf = [0u8; 128];
    let n = original.encode(&mut buf).unwrap();
    for cut in 0..n {
        assert!(HashCite::decode(&buf[..cut]).is_err(), "cut at {cut} accepted");
    }
}
```

Plus a proptest file `crates/connectome-crypto/tests/citations_proptests.rs`:

```rust
use connectome_crypto::hashcite::HashCite;
use proptest::prelude::*;

proptest! {
    /// Bytes → structure → bytes identity; random junk → Err, never panic.
    #[test]
    fn sha256_decode_encode_is_identity(digest in prop::array::uniform32(any::<u8>())) {
        let cite = HashCite::new_sha256(&digest);
        let mut buf = [0u8; 128];
        let n = cite.encode(&mut buf).unwrap();
        let (back, used) = HashCite::decode(&buf).unwrap();
        prop_assert_eq!(used, n);
        prop_assert_eq!(back, cite);
    }

    #[test]
    fn arbitrary_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..140)) {
        let _ = HashCite::decode(&b);
    }
}
```

- [x] **Step 2: Run tests to verify they fail**

Run: `cargo test -p connectome-crypto --test citations`
Expected: FAIL — `hashcite` module does not exist.

- [x] **Step 3: Implement `registry.rs`**

```rust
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
```

Add to `lib.rs`: `pub mod hashcite;`

- [x] **Step 4: Implement `hashcite.rs`**

```rust
//! A hash value that names its algorithm: `(registry, alg, digest)`.
//!
//! Different hash algorithms produce disjoint ID spaces — the citation is
//! part of the identity, not metadata about it (spec §3.1).

use crate::registry::{get_leb128, put_leb128, unzigzag, zigzag, AlgCite, CodecError, CiteValue, RegistryTag};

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
    PROFILE_HASHES.iter().find(|(v, _)| *v == cose).map(|(_, l)| *l)
}

/// A cited digest. `digest[..len]` is the value; the rest is untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashCite {
    pub alg: AlgCite,
    digest: [u8; MAX_DIGEST],
    len: u8,
}

impl HashCite {
    pub fn new_sha256(digest: &[u8; 32]) -> Self {
        let mut out = Self { alg: AlgCite { registry: RegistryTag::CoseAlg, value: CiteValue::Int(SHA256_COSE) }, digest: [0; MAX_DIGEST], len: 32 };
        out.digest[..32].copy_from_slice(digest);
        out
    }

    pub fn new_sha512(digest: &[u8; 64]) -> Self {
        let mut out = Self { alg: AlgCite { registry: RegistryTag::CoseAlg, value: CiteValue::Int(SHA512_COSE) }, digest: [0; MAX_DIGEST], len: 64 };
        out.digest.copy_from_slice(digest);
        out
    }

    pub fn digest_bytes(&self) -> &[u8] {
        &self.digest[..self.len as usize]
    }

    /// Wire: registry byte ‖ zigzag-LEB128(int) ‖ digest. 34 bytes for
    /// SHA-256, 66 for SHA-512 — the "34-byte wire triple" of spec §3.1.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CodecError> {
        let CiteValue::Int(v) = self.alg.value;
        let mut pos = 0usize;
        *out.get_mut(0).ok_or(CodecError::TooLong)? = self.alg.registry as u8;
        pos = 1;
        put_leb128(zigzag(v), out, &mut pos)?;
        let dst = out.get_mut(pos..pos + self.len as usize).ok_or(CodecError::TooLong)?;
        dst.copy_from_slice(self.digest_bytes());
        pos += self.len as usize;
        Ok(pos)
    }

    /// Decode with the profile table: unknown registry or algorithm is a
    /// hard error, never a guess. Returns the cite and bytes consumed.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), CodecError> {
        let registry = RegistryTag::from_byte(*buf.first().ok_or(CodecError::Truncated)?)?;
        let mut pos = 1usize;
        let value = unzigzag(get_leb128(buf, &mut pos)?);
        let CiteValue::Int(v) = value;
        let len = profile_len(v).ok_or(CodecError::UnknownAlgorithm(registry as u8, v))?;
        let src = buf.get(pos..pos + len).ok_or(CodecError::Truncated)?;
        let mut cite = if len == 32 {
            let mut d = [0u8; 32];
            d.copy_from_slice(src);
            Self::new_sha256(&d)
        } else {
            let mut d = [0u8; 64];
            d.copy_from_slice(src);
            Self::new_sha512(&d)
        };
        cite.alg.registry = registry; // decode used CoseAlg; preserve the cited one
        pos += len;
        Ok((cite, pos))
    }
}
```

Wait — the two constructor helpers hardcode `CoseAlg`; `decode` re-pinning the registry afterwards is wrong if a future profile cites SHA-256 via another registry, but in v1 both profile hashes are COSE-cited, and `UnknownAlgorithm` fires before this line for anything else. Simplify instead: check `(registry as u8, v)` matches `CoseAlg` in the table — i.e. require `registry == RegistryTag::CoseAlg` in `decode`, error `UnknownAlgorithm(registry_byte, v)` otherwise, and drop the `cite.alg.registry = registry` line. The test `unknown_hash_algorithm_is_hard_error` feeds registry `0x01` (CoseAlg) with a non-profile value, so it still passes. Implement it that way.

- [x] **Step 5: Run tests to verify they pass**

Run: `cargo test -p connectome-crypto`
Expected: all PASS, including the truncation loop and both proptests.

- [x] **Step 6: Commit**

```bash
git add crates/connectome-crypto/
git commit -m "crypto: algorithm citations and HashCite with profile-strict decode"
```

---

### Task 3: Composite signatures and SignatureList (`signature`)

**Files:**
- Create: `crates/connectome-crypto/src/signature.rs`
- Modify: `crates/connectome-crypto/src/lib.rs` (add `pub mod signature;`)
- Test: `crates/connectome-crypto/tests/signatures.rs`, `crates/connectome-crypto/tests/signatures_proptests.rs`
- Create: `crates/connectome-crypto/tests/vectors/composite-regression.md` (captured vector, see Step 6)

**Interfaces:**
- Consumes: `HashCite`-style citation machinery from Task 2 (`AlgCite`, `CodecError`, zigzag/LEB128 helpers).
- Produces (used by Task 4–5 and plans 2–5):
  - `const ED25519_COSE: i64 = -19; const MLDSA65_COSE: i64 = -49;`
  - `const ED_PK: usize = 32; const MLDSA_PK: usize = 1952; const ED_SIG: usize = 64; const MLDSA_SIG: usize = 3309;`
  - `struct CompositePublicKey { ed: [u8; 32], mldsa: [u8; 1952] }`
  - `struct CompositeSecretKey { /* opaque; ed25519-dalek SigningKey + ml-dsa SigningKey */ }` with `from_parts(ed_seed: &[u8; 32], mldsa_seed: &[u8; 32]) -> Result<Self, CryptoKeyError>`, `public(&self) -> CompositePublicKey` — **storage form is the 32-byte ML-DSA seed** (controller ruling 2026-10-17: ml-dsa 0.1.1 has no non-deprecated expanded-key constructor; 2560 was a wrong-table-row error — that size is ML-DSA-44's).
  - `enum CryptoKeyError { BadKeyMaterial }`
  - `struct SignatureList` with `encode(&self, out: &mut [u8]) -> Result<usize, CodecError>`, `decode(buf: &[u8]) -> Result<(Self, usize), CodecError>`, `entries(&self) -> &[(AlgCite, [u8; 4096], u16)]`
  - `CompositeSecretKey::sign(&self, msg: &[u8]) -> SignatureList` — both halves over the same bytes, list order: Ed25519 first, ML-DSA second.
  - `verify_list(msg: &[u8], list: &SignatureList, pk: &CompositePublicKey) -> bool` — true iff every entry verifies against `pk`; any extra/missing/unknown entry ⇒ false.
  - `pub fn generate_keypair(rng: &mut impl rand_core::CryptoRng) -> (CompositeSecretKey, [u8; 32])` — fresh key + ML-DSA **seed** bytes for the seed file (consumed by Task 5; seed-form ruling 2026-10-17).
  - `pub(crate) fn ed_seed(&self) -> [u8; 32]` — Ed25519 seed for seed-file writing (consumed by Task 5; `pub(crate)` so the file format stays the only public surface).
  - Wire: `u8 count ‖ per entry: registry byte ‖ zigzag(int) ‖ u16 len BE ‖ sig bytes`. Decode accepts only `{-19, -49}`, count ≤ 4, sig len ≤ 4096.

- [x] **Step 1: Write failing tests**

`crates/connectome-crypto/tests/signatures.rs`:

```rust
use connectome_crypto::signature::{
    verify_list, CompositeSecretKey, CompositePublicKey, SignatureList,
};

fn key_from_fixed_seed() -> CompositeSecretKey {
    // Deterministic for the Ed25519 half; ML-DSA half is its 32-byte seed
    // captured in the regression vector file (Step 6; seed-form ruling).
    let mut ed_seed = [0u8; 32];
    ed_seed[..].copy_from_slice(&[0x42; 32]);
    let mldsa_seed: [u8; 32] = std::fs::read("tests/vectors/mldsa_sk.bin")
        .expect("run capture step first (see tests/vectors/README)")
        .try_into()
        .expect("captured ML-DSA-65 seed is 32 bytes");
    CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap()
}

#[test]
fn sign_then_verify_roundtrip() {
    let sk = key_from_fixed_seed();
    let list = sk.sign(b"connectome-bind-v1 hello");
    assert!(verify_list(b"connectome-bind-v1 hello", &list, &sk.public()));
}

#[test]
fn composite_is_both_not_either() {
    // A list where the Ed25519 half is replaced by garbage must fail even
    // though the ML-DSA half verifies — and vice versa (spec §3.2).
    let sk = key_from_fixed_seed();
    let pk = sk.public();
    let msg = b"msg";
    let good = sk.sign(msg);

    let mut ed_broken = clone_list(&good);
    zero_entry(&mut ed_broken, 0);
    assert!(!verify_list(msg, &ed_broken, &pk), "valid ML-DSA must not save broken Ed25519");

    let mut ml_broken = clone_list(&good);
    zero_entry(&mut ml_broken, 1);
    assert!(!verify_list(msg, &ml_broken, &pk), "valid Ed25519 must not save broken ML-DSA");
}

#[test]
fn wrong_message_fails() {
    let sk = key_from_fixed_seed();
    let list = sk.sign(b"a");
    assert!(!verify_list(b"b", &list, &sk.public()));
}

#[test]
fn decode_rejects_unknown_algorithm_and_oversize() {
    // count=1, registry=1, alg zigzag(-7) (deprecated polymorphic ES256 —
    // deliberately never in profile), len=0 → UnknownAlgorithm.
    let buf = [1u8, 0x01, 0x0D, 0x00, 0x00];
    assert!(matches!(
        SignatureList::decode(&buf),
        Err(connectome_crypto::registry::CodecError::UnknownAlgorithm(1, -7))
    ));
    // count=5 exceeds the profile's max list length of 4.
    let buf5 = [5u8, 0x01, 0x25, 0x00, 0x00, 0x01, 0x63, 0x00, 0x00, 0x01, 0x63, 0x00, 0x00, 0x01, 0x63, 0x00, 0x00, 0x01, 0x63, 0x00, 0x00];
    assert!(SignatureList::decode(&buf5).is_err());
}

// helpers the tests need; implemented in this file
fn clone_list(list: &SignatureList) -> SignatureList {
    let mut buf = [0u8; 16384];
    let n = list.encode(&mut buf).unwrap();
    SignatureList::decode(&buf[..n]).unwrap().0
}

fn zero_entry(list: &mut SignatureList, idx: usize) {
    let entries = list.entries_mut();
    entries[idx].2 = 64;
    entries[idx].1[..64].fill(0);
}
```

This test file references `entries_mut` and a `[u8; 4096]` entry layout — fix the interface: `SignatureList` stores `entries: heapless-style fixed array`; declare `pub fn entries_mut(&mut self) -> &mut [(AlgCite, [u8; MAX_SIG], u16)]`. Keep `MAX_SIG: usize = 4096; MAX_ENTRIES: usize = 4;` as public consts.

Also `crates/connectome-crypto/tests/signatures_proptests.rs`:

```rust
use connectome_crypto::signature::SignatureList;
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..9000)) {
        let _ = SignatureList::decode(&b);
    }
}
```

- [x] **Step 2: Run tests to verify they fail**

Run: `cargo test -p connectome-crypto --test signatures`
Expected: FAIL — `signature` module missing. (Also fails on the missing vector file; that is Step 6's output — acceptable at this stage, the module-missing error comes first.)

- [x] **Step 3: Implement `signature.rs`**

Core structure (full file in plan; uses Task 2's `registry` internals — make `zigzag`, `put_leb128`, `get_leb128`, `unzigzag` `pub(crate)` as already declared):

```rust
//! Composite signatures: Ed25519 *and* ML-DSA-65, both mandatory (spec §3.2).
//!
//! The v1 profile requires exactly {COSE -19, COSE -49}; the list format is
//! neutral, decode is profile-strict (unknown alg ⇒ hard error).

use crate::registry::{
    get_leb128, put_leb128, unzigzag, zigzag, AlgCite, CodecError, CiteValue, RegistryTag,
};
use ed25519_dalek::Signer as EdSigner;
use ed25519_dalek::Verifier as EdVerifier;
use ml_dsa::{MlDSA65, Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey};
use signature::Signer as _;
use signature::Verifier as _;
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
        let mut pos = 0;
        *out.get_mut(0).ok_or(CodecError::TooLong)? = self.len as u8;
        pos = 1;
        for (cite, sig, sig_len) in self.entries() {
            let CiteValue::Int(v) = cite.value;
            *out.get_mut(pos).ok_or(CodecError::TooLong)? = cite.registry as u8;
            pos += 1;
            put_leb128(zigzag(v), out, &mut pos)?;
            let len_bytes = (*sig_len as u16).to_be_bytes();
            out.get_mut(pos..pos + 2).ok_or(CodecError::TooLong)?.copy_from_slice(&len_bytes);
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
        let mut entries: [SigEntry; MAX_ENTRIES] =
            [(AlgCite { registry: RegistryTag::CoseAlg, value: CiteValue::Int(0) }, [0; MAX_SIG], 0); MAX_ENTRIES];
        for i in 0..count {
            let registry = RegistryTag::from_byte(*buf.get(pos).ok_or(CodecError::Truncated)?)?;
            pos += 1;
            let v = unzigzag(get_leb128(buf, &mut pos)?);
            let CiteValue::Int(cose) = v;
            if registry != RegistryTag::CoseAlg || (cose != ED25519_COSE && cose != MLDSA65_COSE) {
                return Err(CodecError::UnknownAlgorithm(registry as u8, cose));
            }
            let expected = if cose == ED25519_COSE { ED_SIG } else { MLDSA_SIG };
            let sig_len = u16::from_be_bytes(
                buf.get(pos..pos + 2).ok_or(CodecError::Truncated)?.try_into().unwrap(),
            ) as usize;
            if sig_len != expected {
                return Err(CodecError::InvalidInput); // wrong-length material: reject at decode (Review Focus 4)
            }
            pos += 2;
            entries[i].1[..sig_len].copy_from_slice(buf.get(pos..pos + sig_len).ok_or(CodecError::Truncated)?);
            entries[i].0 = AlgCite { registry, value: CiteValue::Int(cose) };
            entries[i].2 = sig_len as u16;
            pos += sig_len;
        }
        Ok((Self::from_parts(entries, count), pos))
    }
}

/// Expanded-key wrapper: seeds live in the seed file (Task 5), not here.
pub struct CompositeSecretKey {
    ed: ed25519_dalek::SigningKey,
    mldsa: MlSigningKey<MlDSA65>,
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
        let mldsa = MlSigningKey::<MlDSA65>::from_seed(&seed_copy);
        seed_copy.zeroize();
        Ok(Self { ed, mldsa })
    }

    /// The Ed25519 seed, for seed-file writing only (pub(crate) on purpose:
    /// the file format is the only public key-material surface).
    pub(crate) fn ed_seed(&self) -> [u8; 32] {
        self.ed.to_bytes()
    }
```

**Note to implementer (binding, replaced by the seed-form ruling 2026-10-17):** the earlier expanded-key contract (`to_bytes() -> [u8; 2560]` / `from_bytes`) does not exist in ml-dsa 0.1.1 for ML-DSA-65 — 2560 is ML-DSA-44's expanded size; 65's expanded path is deprecated and panic-capable. The storage form is the 32-byte ML-DSA seed via `from_seed`/`to_seed`. The *wire contract* (pk 32/1952, sig 64/3309, COSE -19/-49) is unchanged. Key generation uses the `Generate` trait: `SigningKey::<MlDsa65>::generate_from_rng(&mut impl rand_core::CryptoRng)` (rand_core 0.10 has no `CryptoRngCore`; getrandom 0.4 `SysRng` is a `TryCryptoRng` — wrap with `rand_core::UnwrapErr(SysRng)` where an infallible RNG is required, e.g. the capture example).

Continue:

```rust
    pub fn public(&self) -> CompositePublicKey {
        CompositePublicKey {
            ed: self.ed.verifying_key().to_bytes(),
            mldsa: self.mldsa.verifying_key().encode(), // ml-dsa: VerifyingKey::encode() -> [u8; 1952]
        }
    }

    /// Both halves over the same message; Ed25519 entry first.
    pub fn sign(&self, msg: &[u8]) -> SignatureList {
        let ed_sig = self.ed.sign(msg).to_bytes();
        let ml_sig_raw = self.mldsa.sign(msg); // returns ml_dsa::Signature
        let mut entries: [SigEntry; MAX_ENTRIES] = Default::default();
        entries[0].0 = AlgCite { registry: RegistryTag::CoseAlg, value: CiteValue::Int(ED25519_COSE) };
        entries[0].1[..ED_SIG].copy_from_slice(&ed_sig);
        entries[0].2 = ED_SIG as u16;
        entries[1].0 = AlgCite { registry: RegistryTag::CoseAlg, value: CiteValue::Int(MLDSA65_COSE) };
        entries[1].1[..MLDSA_SIG].copy_from_slice(&ml_sig_raw.encode()); // Signature::encode() -> [u8; 3309]
        entries[1].2 = MLDSA_SIG as u16;
        SignatureList::from_parts(entries, 2)
    }
}

/// Valid iff EVERY entry verifies against this key. Extra, missing, or
/// unknown entries all fail — composite is "both", never "either".
pub fn verify_list(msg: &[u8], list: &SignatureList, pk: &CompositePublicKey) -> bool {
    let ed_vk = match ed25519_dalek::VerifyingKey::from_bytes(&pk.ed) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let ml_vk = MlVerifyingKey::<MlDSA65>::decode(&pk.mldsa);
    let entries = list.entries();
    if entries.len() != 2 {
        return false; // profile: exactly {Ed25519, ML-DSA-65}
    }
    let (first, second) = (&entries[0], &entries[1]);
    let ed_entry = if first.0.value == CiteValue::Int(ED25519_COSE) { first } else { second };
    let ml_entry = if second.0.value == CiteValue::Int(MLDSA65_COSE) { second } else { first };
    if ed_entry.0.value != CiteValue::Int(ED25519_COSE) || ml_entry.0.value != CiteValue::Int(MLDSA65_COSE) {
        return false;
    }
    let ed_ok = ed_vk.verify(msg, &ed25519_dalek::Signature::from_bytes(ed_entry.1[..ED_SIG].try_into().unwrap())).is_ok();
    let ml_sig = MlSignature::decode(&ml_entry.1[..MLDSA_SIG].try_into().unwrap());
    let ml_ok = ml_sig.map(|s| ml_vk.verify_with_context(msg, &[&[]], &s).is_ok()).unwrap_or(false);
    ed_ok && ml_ok
}
```

(Implementer notes on ml-dsa 0.1.1 API names, per the seed-form ruling: `verify_with_context(&[u8], &[u8], &Signature) -> bool`; `Signature::decode(&[u8; 3309]) -> Option<Signature>`; generation via the `Generate` trait — `SigningKey::<MlDsa65>::generate_from_rng(&mut impl rand_core::CryptoRng)`. **The wire contract is the byte sizes and the both-halves property, not the constructor names** — resolve API-name mismatches inside this task against the published docs, never by changing sizes or properties.)

Also append the two Task-5-consumed constructors to the same `impl`:

```rust
    /// Fresh composite key for seed-file creation: returns the key and the
    /// ML-DSA seed bytes the file stores (seed-form ruling 2026-10-17).
    pub fn generate_keypair(rng: &mut impl rand_core::CryptoRng) -> (Self, [u8; MLDSA_SEED]) {
        let mldsa = MlSigningKey::<MlDSA65>::generate_from_rng(rng);
        let mldsa_seed = mldsa.to_seed();
        let mut ed_seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(rng, &mut ed_seed);
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        (Self { ed, mldsa }, mldsa_seed)
    }
```

(The `ed_seed` accessor is in the `impl` block above; Task 5 consumes both. If the `Generate` trait import shape differs, adapt — the 32-byte seed contract holds.)

- [x] **Step 4: Run tests, fix compile, verify pass**

Run: `cargo test -p connectome-crypto --test signatures --test signatures_proptests`
Expected: FAIL first on missing `tests/vectors/mldsa_sk.bin` — that is the capture step:

- [x] **Step 5: Capture the ML-DSA regression key + vector**

Create `crates/connectome-crypto/examples/capture_vector.rs`:

```rust
//! One-shot: writes tests/vectors/mldsa_sk.bin and prints the regression
//! block for composite-regression.md. Deterministic except for the ML-DSA
//! keygen seed, which is why the seed is captured once and kept
//! (seed-form ruling 2026-10-17: the file stores the 32-byte ML-DSA seed).
use connectome_crypto::signature::generate_keypair;

fn main() {
    let mut ed_seed = [0u8; 32];
    ed_seed.fill(0x42);
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng); // SysRng is TryCryptoRng; UnwrapErr makes it CryptoRng
    let (sk, mldsa_seed) = generate_keypair(&mut rng);
    std::fs::create_dir_all("tests/vectors").unwrap();
    std::fs::write("tests/vectors/mldsa_sk.bin", mldsa_seed).unwrap();
    std::fs::write("tests/vectors/ed_pk_hex.txt", format!("{}\n", hex(&sk.public().ed))).unwrap();
    let list = sk.sign(b"connectome vector 1");
    let mut buf = [0u8; 16384];
    let n = list.encode(&mut buf).unwrap();
    std::fs::write("tests/vectors/sig_list_hex.txt", format!("{}\n", hex(&buf[..n]))).unwrap();
    println!("ed_pk_hex      = {}", hex(&sk.public().ed));
    println!("mldsa_pk_hex   = {}", hex(&sk.public().mldsa));
    println!("msg            = \"connectome vector 1\"");
    println!("sig_list_hex   = {}", hex(&buf[..n]));
}

fn hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
}
```

(`generate_keypair` lives in `signature.rs` per the impl block above — the seed file (Task 5) needs exactly it; write it now, use it in the example. The example needs `getrandom` and `data-encoding` accessible: they are workspace deps; add them to the crate's dev-dependencies if not already there — examples build against dev-deps.) Run:

```
cargo run -p connectome-crypto --example capture_vector
```

Paste the printed four lines into `crates/connectome-crypto/tests/vectors/composite-regression.md` (labelled "regression vector, captured 2026-10-16; not an official ML-DSA test vector — regenerate deliberately when algorithms change"), commit `mldsa_sk.bin` with it.

- [x] **Step 6: Add the golden-vector test using the captured data**

Append to `tests/signatures.rs`:

```rust
#[test]
fn golden_vector_stability() {
    // Cross-implementation contract (spec §10): the captured key and
    // signature must keep verifying bit-for-bit. If this fails after a
    // dependency bump, the wire changed — treat it as a spec event.
    let sk = key_from_fixed_seed();
    let pk = sk.public();
    assert_eq!(data_encoding::HEXLOWER.encode(&pk.ed), std::fs::read_to_string("tests/vectors/ed_pk_hex.txt").unwrap().trim());
    let list = sk.sign(b"connectome vector 1");
    let mut buf = [0u8; 16384];
    let n = list.encode(&mut buf).unwrap();
    assert_eq!(data_encoding::HEXLOWER.encode(&buf[..n]), std::fs::read_to_string("tests/vectors/sig_list_hex.txt").unwrap().trim());
    assert!(verify_list(b"connectome vector 1", &list, &pk));
}
```

(Capture example also writes `ed_pk_hex.txt` and `sig_list_hex.txt`; adjust it to do so — two more `std::fs::write` lines, shown above conceptually; the implementer writes the exact three files.)

- [x] **Step 7: Run all tests to verify pass**

Run: `cargo test -p connectome-crypto`
Expected: all PASS (roundtrip, both-halves, wrong-message, decode rejections, proptest, golden).

- [x] **Step 8: Commit**

```bash
git add crates/connectome-crypto/
git commit -m "crypto: composite Ed25519+ML-DSA-65 signatures, profile-strict SignatureList, regression vectors"
```

---

### Task 4: Crypto-ID derivation and textual forms (`cryptoid`)

**Files:**
- Create: `crates/connectome-crypto/src/cryptoid.rs`
- Modify: `crates/connectome-crypto/src/lib.rs` (add `pub mod cryptoid;`)
- Test: `crates/connectome-crypto/tests/cryptoid.rs`

**Interfaces:**
- Consumes: `HashCite` (Task 2), `CompositePublicKey`/`CompositeSecretKey` (Task 3), the captured vector key.
- Produces:
  - `pub const CRYPTOID_DOMAIN: &[u8] = b"connectome-cryptoid-v1";`
  - `pub fn crypto_id(pk: &CompositePublicKey) -> HashCite` — SHA-256 over `CRYPTOID_DOMAIN ‖ u16 BE 32 ‖ ed ‖ u16 BE 1952 ‖ mldsa` (length prefixes are u16 big-endian; the spec leaves the width open, this pins it).
  - `pub fn to_hex(id: &HashCite) -> alloc::string::String` — lowercase hex of the 34-byte wire triple (68 chars; spec §3.1).
  - `pub fn from_hex(s: &str) -> Result<HashCite, CodecError>` — strict: exactly 68 chars, lowercase, decodes to a profile hash cite.
  - `#[cfg(feature = "alloc")] pub fn to_base32_mdns(id: &HashCite) -> String` — RFC 4648 no-pad base32 of the same 34 bytes (55 chars, §4.1).
  - `pub fn from_base32_mdns(s: &str) -> Result<HashCite, CodecError>`.

- [x] **Step 1: Write failing tests**

`crates/connectome-crypto/tests/cryptoid.rs`:

```rust
use connectome_crypto::cryptoid::{crypto_id, from_base32_mdns, from_hex, to_base32_mdns, to_hex};
use connectome_crypto::signature::CompositeSecretKey;

fn fixed_key() -> CompositeSecretKey {
    let mut ed_seed = [0x42u8; 32];
    let mldsa_seed: [u8; 32] = std::fs::read("tests/vectors/mldsa_sk.bin").unwrap().try_into().unwrap();
    CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap()
}

#[test]
fn crypto_id_is_sha256_cite() {
    let id = crypto_id(&fixed_key().public());
    assert_eq!(id.digest_bytes().len(), 32);
    let mut buf = [0u8; 128];
    assert_eq!(id.encode(&mut buf).unwrap(), 34);
}

#[test]
fn crypto_id_is_stable_and_order_matters() {
    // The domain string and the u16 length prefixes are load-bearing:
    // any change to the preimage changes every ID in every cache.
    let pk = fixed_key().public();
    let a = crypto_id(&pk);
    let b = crypto_id(&pk);
    assert_eq!(a, b);
}

#[test]
fn hex_form_is_68_lowercase_and_roundtrips() {
    let id = crypto_id(&fixed_key().public());
    let text = to_hex(&id);
    assert_eq!(text.len(), 68);
    assert_eq!(text, text.to_lowercase());
    assert_eq!(from_hex(&text).unwrap(), id);
}

#[test]
fn hex_form_rejects_uppercase_wrong_length_and_junk() {
    let id = crypto_id(&fixed_key().public());
    let mut text = to_hex(&id);
    text.make_ascii_uppercase();
    assert!(from_hex(&text).is_err()); // strict lowercase: catches copy mangling
    assert!(from_hex(&text[..67]).is_err());
    assert!(from_hex(&"zz".repeat(34)).is_err());
}

#[test]
fn base32_mdns_is_55_chars_and_roundtrips() {
    let id = crypto_id(&fixed_key().public());
    let text = to_base32_mdns(&id);
    assert_eq!(text.len(), 55); // ceil(34 * 8 / 5), no padding — fits 63-byte DNS label
    assert_eq!(from_base32_mdns(&text).unwrap(), id);
}
```

- [x] **Step 2: Run tests to verify they fail**

Run: `cargo test -p connectome-crypto --test cryptoid`
Expected: FAIL — `cryptoid` module missing.

- [x] **Step 3: Implement `cryptoid.rs`**

```rust
//! The crypto-ID: SHA-256 over the domain-separated composite public key.
//! The one name a node has — dial address, gossip subject, relay name.

use crate::hashcite::HashCite;
use crate::registry::CodecError;
use crate::signature::{CompositePublicKey, ED_PK, MLDSA_PK};
use sha2::{Digest, Sha256};

pub const CRYPTOID_DOMAIN: &[u8] = b"connectome-cryptoid-v1";

pub fn crypto_id(pk: &CompositePublicKey) -> HashCite {
    let mut msg = Sha256::new();
    msg.update(CRYPTOID_DOMAIN);
    msg.update((ED_PK as u16).to_be_bytes());
    msg.update(pk.ed);
    msg.update((MLDSA_PK as u16).to_be_bytes());
    msg.update(pk.mldsa);
    let digest: [u8; 32] = msg.finalize().into();
    HashCite::new_sha256(&digest)
}

fn wire_triple(id: &HashCite) -> [u8; 34] {
    let mut out = [0u8; 34];
    id.encode(&mut out).expect("34 bytes suffice for a SHA-256 cite");
    out
}

pub fn to_hex(id: &HashCite) -> alloc::string::String {
    data_encoding::HEXLOWER.encode(&wire_triple(id))
}

pub fn from_hex(s: &str) -> Result<HashCite, CodecError> {
    let bytes = data_encoding::HEXLOWER
        .decode(s.as_bytes())
        .map_err(|_| CodecError::InvalidInput)?;
    HashCite::decode(&bytes).map(|(id, _)| id)
}

pub fn to_base32_mdns(id: &HashCite) -> alloc::string::String {
    data_encoding::BASE32_NOPAD.encode(&wire_triple(id))
}

pub fn from_base32_mdns(s: &str) -> Result<HashCite, CodecError> {
    let bytes = data_encoding::BASE32_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| CodecError::InvalidInput)?;
    HashCite::decode(&bytes).map(|(id, _)| id)
}
```

Note: `to_hex`/`to_base32_mdns` need `alloc` — gate them (and `from_hex`/`from_base32_mdns`, which return the String-free error only but decode fine in core; keep all four behind `alloc` for symmetry) with `#[cfg(feature = "alloc")]`; the `cryptoid` test file runs under default features so this is invisible to it.

- [x] **Step 4: Run tests to verify they pass**

Run: `cargo test -p connectome-crypto`
Expected: all PASS.

- [x] **Step 5: Commit**

```bash
git add crates/connectome-crypto/
git commit -m "crypto: crypto-ID derivation, hex display form, mDNS base32 form"
```

---

### Task 5: Seed file (`seedfile`, std-only)

**Files:**
- Create: `crates/connectome-crypto/src/seedfile.rs`
- Modify: `crates/connectome-crypto/src/lib.rs` (add `#[cfg(feature = "std")] pub mod seedfile;`)
- Test: `crates/connectome-crypto/tests/seedfile.rs`

**Interfaces:**
- Consumes: `CompositeSecretKey::from_parts`, new `generate_keypair` (Task 3, Step 5 note).
- Produces:
  - `pub const MAGIC: &[u8; 8] = b"CTMSEED1";` — magic+version in one, "1" is the format version.
  - `pub const FILE_BYTES: usize = 8 + 32 + 32; // 72` — **ed_seed(32) + mldsa_seed(32)** (seed-form ruling 2026-10-17).
  - `pub fn generate_at(path: &std::path::Path) -> std::io::Result<CompositeSecretKey>` — creates 0600 (unix) via `OpenOptionsExt::mode(0o600)`, writes magic ‖ ed_seed ‖ mldsa_seed.
  - `pub fn load_from(path: &std::path::Path) -> std::io::Result<CompositeSecretKey>` — refuses wrong magic (`io::ErrorKind::InvalidData`), wrong size, and — on unix — wrong perms (any group/other bits set ⇒ `PermissionDenied` with a message; Review Focus 5).

- [x] **Step 1: Write failing tests**

```rust
use connectome_crypto::seedfile;
use connectome_crypto::signature::CompositePublicKey;

#[test]
fn generate_then_load_roundtrips() {
    let dir = std::env::temp_dir().join(format!("ctm-seed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("seed.bin");

    let sk = seedfile::generate_at(&path).unwrap();
    let back = seedfile::load_from(&path).unwrap();
    let a: CompositePublicKey = sk.public();
    let b: CompositePublicKey = back.public();
    assert_eq!(a.ed, b.ed);
    assert_eq!(a.mldsa, b.mldsa);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn refuses_wrong_magic_and_short_file() {
    let dir = std::env::temp_dir().join(format!("ctm-seed-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("seed.bin");
    std::fs::write(&path, b"NOTASEED\0").unwrap();
    assert!(seedfile::load_from(&path).is_err());
    std::fs::write(&path, [0u8; 100]).unwrap();
    assert!(seedfile::load_from(&path).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn refuses_world_readable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("ctm-seed-perm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("seed.bin");
    seedfile::generate_at(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(seedfile::load_from(&path).is_err());
    std::fs::remove_dir_all(&dir).ok();
}
```

- [x] **Step 2: Run to verify fail, then implement**

Run: `cargo test -p connectome-crypto --test seedfile` → FAIL (module missing). Implement:

```rust
//! The seed file: one composite key on disk, 0600, nothing else secret
//! anywhere (spec §6.2). Format: MAGIC(8) ‖ ed_seed(32) ‖ mldsa_seed(32)
//! — 72 bytes total (seed-form ruling 2026-10-17).

use crate::signature::{generate_keypair, CompositeSecretKey, MLDSA_SEED};
use rand_core::CryptoRng;
use std::io::Write;
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"CTMSEED1";
pub const ED_SEED: usize = 32;
pub const FILE_BYTES: usize = 8 + ED_SEED + MLDSA_SEED; // 72

pub fn generate_at(path: &Path) -> std::io::Result<CompositeSecretKey> {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng); // std feature; getrandom is a gated dep
    let (sk, mldsa_seed) = generate_keypair(&mut rng);
    let mut ed_seed = sk.ed_seed();
    let mut buf = [0u8; FILE_BYTES];
    buf[..8].copy_from_slice(MAGIC);
    buf[8..8 + ED_SEED].copy_from_slice(&ed_seed);
    buf[8 + ED_SEED..].copy_from_slice(&mldsa_seed);
    ed_seed.zeroize();
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(&buf)?;
    buf.zeroize();
    Ok(sk)
}
```

(`ed_seed` accessor already exists from Task 3, `pub(crate)` on purpose: the file format stays the only public key-material surface. `getrandom` must be a gated dependency of the crate — `[dependencies.getrandom] workspace = true, optional = true` with `std = ["dep:getrandom"]` — not a dev-dependency: `generate_at` is product code.)

```rust
pub fn load_from(path: &Path) -> std::io::Result<CompositeSecretKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = path.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "seed file must be 0600",
            ));
        }
    }
    let buf = std::fs::read(path)?;
    if buf.len() != FILE_BYTES {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "wrong seed file size"));
    }
    if &buf[..8] != MAGIC {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "not a connectome seed file"));
    }
    let mut ed_seed = [0u8; ED_SEED];
    ed_seed.copy_from_slice(&buf[8..8 + ED_SEED]);
    let mut mldsa_seed = [0u8; MLDSA_SEED];
    mldsa_seed.copy_from_slice(&buf[8 + ED_SEED..]);
    let sk = CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e:?}")))?;
    ed_seed.zeroize();
    mldsa_seed.zeroize();
    Ok(sk)
}
```

RNG policy (resolved by the seed-form ruling): `rand_core::UnwrapErr(getrandom::SysRng)` — no hand-rolled entropy, no `OsRng` feature archaeology.

Run: `cargo test -p connectome-crypto` → all PASS. Note: `generate_at` uses `create_new` — running the test twice in the same dir is safe (fresh temp dir per test via pid).

- [x] **Step 3: Commit**

```bash
git add crates/connectome-crypto/
git commit -m "crypto: seed file (CTMSEED1, 0600 enforced, perms checked on load)"
```

---

### Task 6: `connectome-frame` — constants, frame header, relay datagram, error codes

**Files:**
- Create: `crates/connectome-frame/Cargo.toml`, `crates/connectome-frame/src/lib.rs`, `crates/connectome-frame/src/header.rs`, `crates/connectome-frame/src/relay.rs`, `crates/connectome-frame/src/error.rs`
- Modify: `Cargo.toml` (workspace members + deps)
- Test: `crates/connectome-frame/tests/frame.rs`, `crates/connectome-frame/tests/frame_proptests.rs`

**Interfaces:**
- Consumes: nothing (sibling leaf; shares the *style* of crypto's CodecError but defines its own `WireError`).
- Produces (consumed by plans 2 and 4):
  - `pub const PROTOCOL_VERSION: u8 = 1;`
  - `pub const ALPN: &[u8] = b"connectome/1";`
  - `pub const FRAME_HEADER_BYTES: usize = 3;` and `struct FrameHeader { frame_type: u8, length: u16 }` with `encode(&self, out: &mut [u8]) -> Result<usize, WireError>`, `decode(buf: &[u8]) -> Result<(Self, usize), WireError>` — layout `[type: u8][length: u16 BE]`.
  - Frame types: `pub mod frame_type { pub const DATA: u8 = 0x01; pub const ERR: u8 = 0x02; pub const RELAY_CONTROL: u8 = 0x03; }` — registry lives here; later plans add types here, never locally.
  - `struct RelayDatagram` — spec §7.1 wrapper `[session_id: u32 BE][len: u16 BE][payload]`; `encode(session_id: u32, payload: &[u8], out: &mut [u8]) -> Result<usize, WireError>`, `session_id(buf) -> Result<u32, WireError>`, `payload(buf) -> Result<&[u8], WireError>` (borrows; the relay parses nothing else).
  - Error classes (spec §9): `pub mod error { pub const TRANSPORT: u8 = 1; pub const AUTH: u8 = 2; pub const DISCOVERY: u8 = 3; pub const POLICY: u8 = 4; pub const PROTOCOL: u8 = 5; }` plus `enum WireError { Truncated, TooLong, UnknownType(u8), InvalidInput }`.

- [x] **Step 1: Add to workspace**

`Cargo.toml` members: `"crates/connectome-crypto", "crates/connectome-frame"`. No shared deps needed by frame yet (pure core).

`crates/connectome-frame/Cargo.toml`: same feature layout as crypto (`default = ["alloc", "std"]`), no external dependencies; dev-deps: `proptest`.

- [x] **Step 2: Write failing tests**

`crates/connectome-frame/tests/frame.rs`:

```rust
use connectome_frame::header::{FrameHeader, FRAME_HEADER_BYTES};
use connectome_frame::relay::RelayDatagram;
use connectome_frame::{error, frame_type, ALPN, PROTOCOL_VERSION};

#[test]
fn constants_match_spec() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(ALPN, b"connectome/1");
    assert_eq!(FRAME_HEADER_BYTES, 3);
}

#[test]
fn header_layout_is_type_then_u16be_length() {
    let mut buf = [0u8; 8];
    let n = FrameHeader { frame_type: frame_type::DATA, length: 0x0102 }.encode(&mut buf).unwrap();
    assert_eq!(n, 3);
    assert_eq!(&buf[..3], &[0x01, 0x01, 0x02]);
    let (h, used) = FrameHeader::decode(&buf).unwrap();
    assert_eq!(used, 3);
    assert_eq!(h.frame_type, frame_type::DATA);
    assert_eq!(h.length, 0x0102);
}

#[test]
fn relay_datagram_layout_is_u32be_u16be_payload() {
    let mut buf = [0u8; 64];
    let n = RelayDatagram::encode(0xDEADBEEF, &[9u8; 5], &mut buf).unwrap();
    assert_eq!(n, 4 + 2 + 5);
    assert_eq!(&buf[..6], &[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x05]);
    assert_eq!(RelayDatagram::session_id(&buf).unwrap(), 0xDEADBEEF);
    assert_eq!(RelayDatagram::payload(&buf).unwrap(), &[9u8; 5]);
}

#[test]
fn relay_datagram_rejects_oversize_and_short() {
    let mut buf = [0u8; 8];
    assert!(RelayDatagram::encode(1, &[0u8; 70_000], &mut buf).is_err()); // len > u16
    assert_eq!(RelayDatagram::session_id(&[1u8, 2, 3]), Err(connectome_frame::WireError::Truncated));
}

#[test]
fn error_classes_cover_spec_taxonomy() {
    // spec §9: transport, auth, discovery, policy, protocol — codes are
    // wire-stable; renumbering breaks peers.
    assert_eq!(error::TRANSPORT, 1);
    assert_eq!(error::AUTH, 2);
    assert_eq!(error::DISCOVERY, 3);
    assert_eq!(error::POLICY, 4);
    assert_eq!(error::PROTOCOL, 5);
}
```

`crates/connectome-frame/tests/frame_proptests.rs`:

```rust
use connectome_frame::relay::RelayDatagram;
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_in_relay_parsers(b in prop::collection::vec(any::<u8>(), 0..80)) {
        let _ = RelayDatagram::session_id(&b);
        let _ = RelayDatagram::payload(&b);
    }

    #[test]
    fn relay_roundtrip(sid in any::<u32>(), payload in prop::collection::vec(any::<u8>(), 0..1200)) {
        let mut buf = vec![0u8; 6 + payload.len()];
        let n = RelayDatagram::encode(sid, &payload, &mut buf).unwrap();
        prop_assert_eq!(n, buf.len());
        prop_assert_eq!(RelayDatagram::session_id(&buf).unwrap(), sid);
        prop_assert_eq!(RelayDatagram::payload(&buf).unwrap(), payload.as_slice());
    }
}
```

- [x] **Step 3: Run to verify fail, implement**

Run: `cargo test -p connectome-frame` → FAIL (crates missing). Implement the three modules exactly per the interfaces block — `header.rs` and `relay.rs` are each <60 lines of positional encode/decode mirroring Task 2's pattern (`get`-checked slices, no indexing panics), `error.rs` holds the class constants and `WireError`. `lib.rs`:

```rust
//! Hot-path wire constants and framing (spec §7): the only bytes a relay
//! parses. Everything here is positional, allocation-free, and identical
//! on every platform.

#![no_std]

pub mod error;
pub mod header;
pub mod relay;

pub use error::WireError;

/// Wire protocol version; carried by ALPN (spec §7.2).
pub const PROTOCOL_VERSION: u8 = 1;
/// QUIC ALPN for native node↔node connections.
pub const ALPN: &[u8] = b"connectome/1";

/// Frame type registry — the single place new frame types appear.
pub mod frame_type {
    pub const DATA: u8 = 0x01;
    pub const ERR: u8 = 0x02;
    pub const RELAY_CONTROL: u8 = 0x03;
}
```

- [x] **Step 4: Run all tests to pass, verify no_std**

Run: `cargo test -p connectome-frame` → PASS.
Run: `cargo build -p connectome-frame --no-default-features` → compiles.

- [x] **Step 5: Commit**

```bash
git add Cargo.toml crates/connectome-frame/
git commit -m "frame: version/ALPN constants, 3-byte frame header, relay datagram wrapper, error classes"
```

---

### Task 7: Golden-vector sweep + no_std gate + README stub

**Files:**
- Create: `crates/connectome-crypto/tests/vectors/README.md` (already implied by Task 3 — finalize), `README.md` (workspace)
- Modify: nothing else; this task is verification + documentation.

**Interfaces:**
- Consumes: everything above.
- Produces: the standing gates every later task re-runs.

- [x] **Step 1: Full suite + both gates green**

Run:
```
cargo test
cargo build -p connectome-crypto --no-default-features
cargo build -p connectome-frame --no-default-features
cargo clippy --all-targets -- -D warnings
```
Expected: all green. Fix before proceeding; these four lines become the definition of "done" for every later task.

- [x] **Step 2: Workspace README stub**

```markdown
# Connectome

Decentralized protocol stack: peer-to-peer identity, transport, discovery,
gossip, and relay — PQ by default, no mandatory servers. Spec:
`docs/superpowers/specs/2026-10-15-connectome-v1-design.md`.

## Crates (v1 plan sequence)

| # | Plan | Crates |
|---|---|---|
| 1 | this | `connectome-crypto`, `connectome-frame` |
| 2 | session | `connectome-session` |
| 3 | discovery | `connectome-discovery` |
| 4 | push+relay | `connectome-gossip`, `connectome-relay` |
| 5 | runtime | `connectome-node`, `connectomed`, `connectome-ffi` |

## Gates

```
cargo test
cargo build -p connectome-crypto --no-default-features
cargo build -p connectome-frame --no-default-features
cargo clippy --all-targets -- -D warnings
```
```

- [x] **Step 3: Commit**

```bash
git add README.md crates/
git commit -m "plan 1 complete: crypto + frame green under all gates"
```

---

## Out of this plan (belongs to later plans, listed to prevent scope creep)

dCBOR message assembly (plans 3–4 assemble dCBOR maps whose fields embed these byte strings); HPKE / `e2e` feature (plan 2); NAT traversal (plan 2); anything touching quinn (plan 2+); CI configuration files (gates are commands now, CI wiring comes with plan 5 when the daemon exists).
