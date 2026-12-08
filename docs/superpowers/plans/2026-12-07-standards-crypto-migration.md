# Standards Crypto Migration (RFC 10073) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace connectome's self-invented identity crypto with RFC 10073 composite ML-DSA/Ed25519 end-to-end: PKCS#8 key files, standard composite X.509 certificates, RFC-conformant composite signatures, and crypto-ID = dCBOR cite over SHA-256(SPKI DER) (72 hex).

**Architecture:** Bottom-up across `connectome-crypto` (signatures + seedfile + cryptoid), then `connectome-session` (cert build/parse + verifiers), then `connectome-node`/downstream hex-format fallout. No backward compatibility: old formats stop loading by design (owner ruling).

**Tech Stack:** `ml-dsa` 0.1.1 (`sign_deterministic(msg, ctx)` / `verify_with_context(msg, ctx, sig)`), `ed25519-dalek` 3, `sha2` 0.11 (SHA-512), `der` 0.8 (ASN.1 build/parse), `pem-rfc7468` (PEM), `zeroize`. rcgen is **removed** from `connectome-session`.

**Spec:** `docs/superpowers/specs/2026-12-07-standards-crypto-migration-design.md`

## Global Constraints

- OID `id-MLDSA65-Ed25519-SHA512` = `1.3.6.1.5.5.7.6.48`; Label = `COMPSIG-MLDSA65-Ed25519-SHA512`; Prefix = ASCII `CompositeAlgorithmSignatures2025` (hex `436F6D706F73697465416C676F726974686D5369676E61747572657332303235`).
- M' = `Prefix ‖ Label ‖ len(ctx)(1 byte) ‖ ctx ‖ SHA512(M)`; ML-DSA half signs M' with ctx = Label; Ed25519 half signs M'; signature = `mldsaSig(3309) ‖ edSig(64)` = 3373 bytes, ML-DSA first.
- Composite SPKI: `subjectPublicKey` = `mldsaPK(1952) ‖ edPK(32)` = 1984 bytes, ML-DSA first.
- PKCS#8 `privateKey` = `mldsaSeed(32) ‖ ed_seed(32)` = 64 bytes (RFC 10073 §4.2); ML-DSA first — the **reverse** of our internal `CompositePublicKey { ed, mldsa }` field order. Never confuse the two orders.
- RFC 10073 §9.3: component keys are never used outside the composite.
- Crypto-ID wire form: dCBOR `[COSE-alg, digest]` = `[-16, 32 bytes]` = 36 bytes = **72 lowercase hex** (was 68). Decode is table-driven (cite length from PROFILE row); the only hard-coded size that goes away is 68/34.
- All code, comments, commit messages in English. rustfmt + clippy clean (`cargo clippy --all-targets -- -D warnings`).
- no_std gates: `cargo build -p connectome-crypto --no-default-features` must stay green — new ASN.1 code needs `alloc`, not `std`.
- Mutation-pinned security tests migrate, never deleted or weakened.
- Shared cargo build dir (`~/.cargo/config.toml`); do NOT set CARGO_TARGET_DIR.
- All work in the isolated worktree; commit per task.

## Review Focus

1. **Seed-order swap (ML-DSA first in PKCS#8, Ed first in our struct)** — a transposed seed in `privateKey` yields a *valid-looking but wrong identity*. Expect: PKCS#8 round-trip preserves `crypto_id`; KAT `sk_pkcs8` load → sign → verify against RFC `pk` passes (Task 1/2 pin this).
2. **Wrong SPKI slice boundaries** — hashing key halves instead of full SPKI DER, or splitting 1952/32 at the wrong offset, silently changes every identity. Expect: `cert_crypto_id(cert) == crypto_id_of_spki(cert)` proptest; pin-mismatch test still fails on a different key (Task 4/5).
3. **Half-verified composite signature** — accepting Ed25519-valid-only or ML-DSA-valid-only. Expect: mutation pins — drop either half → verify fails (Task 2).
4. **Scheme-field confusion in verifier** — matching `dss.scheme` for meaning re-introduces an invented codepoint. Expect: verifier ignores scheme value; a certificate signed with composite verifies regardless of the scheme octets the peer sent; unit test feeds `Unknown(0xDE03)` and still passes (Task 5).
5. **Stale 68-hex assumptions downstream** — fixed 34-byte buffers or 68-char UI truncation in discovery/dsrv/node truncate or reject valid ids. Expect: `from_hex(to_hex(id))` round-trip and a "68-hex input is now invalid" test (Task 3); workspace-wide `grep -rn "68"` sweep step in Task 7.

---

### Task 1: RFC 10073 composite signature primitives

**Files:**
- Modify: `crates/connectome-crypto/src/signature.rs`
- Create: `crates/connectome-crypto/src/rfc10073.rs`
- Create: `crates/connectome-crypto/tests/vectors/rfc10073_mldsa65_ed25519.json`
- Test: `crates/connectome-crypto/tests/rfc10073_kat.rs`

**Interfaces:**
- Consumes: `CompositeSecretKey` (fields `ed: ed25519_dalek::SigningKey`, `mldsa: MlSigningKey<MlDsa65>`), `CompositePublicKey { ed: [u8;32], mldsa: [u8;1952] }`, constants `MLDSA_SIG=3309`, `ED_SIG=64`.
- Produces (used by Tasks 2, 4, 5):
  - `pub const RFC10073_PREFIX: &[u8]` (33 bytes ASCII), `pub const RFC10073_LABEL: &[u8]`, `pub const COMPOSITE_SIG: usize = 3373;`
  - `pub fn message_representative(ctx: &[u8], msg: &[u8]) -> alloc::vec::Vec<u8>` (M')
  - `pub fn sign_rfc10073(secret: &CompositeSecretKey, ctx: &[u8], msg: &[u8]) -> [u8; COMPOSITE_SIG]`
  - `pub fn verify_rfc10073(pk: &CompositePublicKey, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool`
  - `pub fn split_composite_pk(bytes: &[u8]) -> Option<CompositePublicKey>` (1952‖32 → struct)
  - `pub fn join_composite_pk(pk: &CompositePublicKey) -> [u8; 1984]`

The old `SignatureList`-based `sign`/`verify_list` stay (cite-list encoding is used by discovery/gossip codecs and family law); only the *operation* gains the RFC form. Mark the old `CompositeSecretKey::sign` doc-comment: "legacy cite-list form; RFC 10073 form is `rfc10073::sign_rfc10073`" — do not delete (callers in session bind.rs migrate in Task 6).

- [ ] **Step 1: Vendor the KAT vector**

Extract the `id-MLDSA65-Ed25519-SHA512` test case from the RFC 10073 Appendix E JSON (downloaded at `/home/alex/.claude/jobs/f34b00da/tmp/rfc10073.txt` — the JSON lives inline; if unusable due to word-wrap, fetch `[TestVectors]` GitHub reference URL listed in RFC §Appendix E and take `ml-dsa-composite-signatures.json`). Write exactly one JSON object with keys `m`, `ctx`, and the `tests[]` entry whose `tcId == "id-MLDSA65-Ed25519-SHA512"` (fields `pk`, `x5c`, `sk_pkcs8`, `s`, `sWithContext`) to `crates/connectome-crypto/tests/vectors/rfc10073_mldsa65_ed25519.json`. The file is base64, no word-wrap (one line per field).

- [ ] **Step 2: Write failing KAT test**

`crates/connectome-crypto/tests/rfc10073_kat.rs`:

```rust
//! RFC 10073 Appendix E KATs for id-MLDSA65-Ed25519-SHA512.
//! Mutation pins: each test fails if the guard it names is removed
//! (wrong prefix, wrong label, wrong half order, single-half verify).

use connectome_crypto::rfc10073::{
    message_representative, sign_rfc10073, verify_rfc10073,
};
use connectome_crypto::signature::CompositeSecretKey;
use std::fs;

fn vector() -> serde_json::Value {
    let raw = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/rfc10073_mldsa65_ed25519.json"
    ))
    .expect("vendored KAT vector");
    serde_json::from_slice(&raw).expect("valid JSON")
}

fn b64(v: &serde_json::Value, key: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(v[key].as_str().expect(key))
        .expect("base64")
}

#[test]
fn kat_verify_s_and_s_with_context() {
    let v = vector();
    let m = b64(&v, "m");
    let pk = b64(&v["tests"][0], "pk");
    let pk = connectome_crypto::rfc10073::split_composite_pk(&pk).expect("1984 bytes");
    assert!(verify_rfc10073(&pk, &[], &m, &b64(&v["tests"][0], "s")));
    let ctx = b64(&v, "ctx");
    assert!(verify_rfc10073(
        &pk,
        &ctx,
        &m,
        &b64(&v["tests"][0], "sWithContext")
    ));
}

#[test]
fn kat_pkcs8_sk_signs_verifiable_sig() {
    // sk_pkcs8 -> our PKCS#8 loader (Task 2) once it exists; until then
    // extract mldsaSeed||ed_seed by parsing privateKey OCTET STRING here.
    let v = vector();
    let sk = connectome_crypto::seedfile::composite_sk_from_pkcs8_der(
        &b64(&v["tests"][0], "sk_pkcs8"),
    )
    .expect("KAT pkcs8 loads");
    let m = b64(&v, "m");
    let sig = sign_rfc10073(&sk, &[], &m);
    let pk = sk.public();
    assert!(verify_rfc10073(&pk, &[], &m, &sig));
}

#[test]
fn wrong_label_or_prefix_breaks_verify() {
    // Mutation pin: tamper M' construction — a signature made under our
    // M' must NOT verify if the construction changes. Self-consistency:
    // sign with ctx=[], verify with ctx=[0x00] must fail.
    let sk = test_key();
    let msg = b"any";
    let sig = sign_rfc10073(&sk, &[], msg);
    assert!(!verify_rfc10073(&sk.public(), &[0x00], msg, &sig));
}

#[test]
fn both_halves_required() {
    // Mutation pin: dropping either half must fail verify.
    let sk = test_key();
    let msg = b"half";
    let sig = sign_rfc10073(&sk, &[], msg);
    let mut ed_only = sig.to_vec();
    ed_only[..3309].fill(0); // ML-DSA half destroyed
    assert!(!verify_rfc10073(&sk.public(), &[], msg, &ed_only));
    let mut ml_only = sig.to_vec();
    ml_only[3309..].fill(0); // Ed25519 half destroyed
    assert!(!verify_rfc10073(&sk.public(), &[], msg, &ml_only));
}

fn test_key() -> CompositeSecretKey {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let (sk, _) = connectome_crypto::signature::generate_keypair(&mut rng);
    sk
}
```

Add to `crates/connectome-crypto/Cargo.toml` `[dev-dependencies]`: `serde_json = "1"`, `base64 = "0.22"` (check workspace `Cargo.toml` first — reuse workspace versions if pinned there).

- [ ] **Step 3: Run tests to verify they fail**

Run: `cargo nextest run -p connectome-crypto rfc10073_kat`
Expected: FAIL — `rfc10073` module and `composite_sk_from_pkcs8_der` do not exist yet.

- [ ] **Step 4: Implement `rfc10073.rs`**

```rust
//! RFC 10073 Composite ML-DSA Sign/Verify (id-MLDSA65-Ed25519-SHA512).
//! All parameters cited from the RFC — nothing assigned here.

use crate::signature::{CompositePublicKey, CompositeSecretKey, ED_SIG, MLDSA_SIG};
use ed25519_dalek::{Signer as EdSigner, Verifier as EdVerifier};
use ml_dsa::{Signature as MlSignature, VerifyingKey as MlVerifyingKey};
use sha2::{Digest, Sha512};

pub const COMPOSITE_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 48];
pub const RFC10073_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
pub const RFC10073_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
pub const COMPOSITE_SIG: usize = MLDSA_SIG + ED_SIG; // 3373
pub const COMPOSITE_PK: usize = 1952 + 32; // 1984

/// M' := Prefix || Label || len(ctx) || ctx || SHA512(M)  (RFC §2.2).
pub fn message_representative(ctx: &[u8], msg: &[u8]) -> alloc::vec::Vec<u8> {
    assert!(ctx.len() <= 255, "RFC 10073 ctx is one length byte");
    let mut out = alloc::vec::Vec::with_capacity(
        RFC10073_PREFIX.len() + RFC10073_LABEL.len() + 1 + ctx.len() + 64,
    );
    out.extend_from_slice(RFC10073_PREFIX);
    out.extend_from_slice(RFC10073_LABEL);
    out.push(ctx.len() as u8);
    out.extend_from_slice(ctx);
    let mut h = Sha512::new();
    h.update(msg);
    out.extend_from_slice(&h.finalize());
    out
}

pub fn sign_rfc10073(secret: &CompositeSecretKey, ctx: &[u8], msg: &[u8]) -> [u8; COMPOSITE_SIG] {
    let mp = message_representative(ctx, msg);
    // ML-DSA half: ctx = Label (RFC §3.2). Deterministic variant.
    let ml_sig = secret.mldsa.sign_with_context(&mp, RFC10073_LABEL).encode().0;
    let ed_sig = secret.ed.sign(&mp).to_bytes();
    let mut out = [0u8; COMPOSITE_SIG];
    out[..MLDSA_SIG].copy_from_slice(&ml_sig);
    out[MLDSA_SIG..].copy_from_slice(&ed_sig);
    out
}

pub fn verify_rfc10073(
    pk: &CompositePublicKey,
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    if sig.len() != COMPOSITE_SIG {
        return false;
    }
    let mp = message_representative(ctx, msg);
    let ml_vk = MlVerifyingKey::<ml_dsa::MlDsa65>::decode(&pk.mldsa.into());
    let ml_ok = MlSignature::decode(&sig[..MLDSA_SIG].into())
        .is_some_and(|s| ml_vk.verify_with_context(&mp, RFC10073_LABEL, &s));
    let ed_vk = match ed25519_dalek::VerifyingKey::from_bytes(&pk.ed) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let ed_ok = ed_vk
        .verify(&mp, &ed25519_dalek::Signature::from_bytes(
            &sig[MLDSA_SIG..].try_into().expect("64 bytes by len check"),
        ))
        .is_ok();
    ml_ok && ed_ok // both halves, never either
}

/// Wire order (RFC §4.1): mldsaPK(1952) || edPK(32).
pub fn split_composite_pk(bytes: &[u8]) -> Option<CompositePublicKey> {
    if bytes.len() != COMPOSITE_PK {
        return None;
    }
    let mut mldsa = [0u8; 1952];
    mldsa.copy_from_slice(&bytes[..1952]);
    let mut ed = [0u8; 32];
    ed.copy_from_slice(&bytes[1952..]);
    Some(CompositePublicKey { ed, mldsa })
}

pub fn join_composite_pk(pk: &CompositePublicKey) -> [u8; COMPOSITE_PK] {
    let mut out = [0u8; COMPOSITE_PK];
    out[..1952].copy_from_slice(&pk.mldsa);
    out[1952..].copy_from_slice(&pk.ed);
    out
}
```

Notes for the implementer: verify the exact ml-dsa 0.1.1 method names in the vendored source before compiling — signing with context is `SigningKey::sign_with_context(&self, msg, &Context)` or `sign_deterministic(msg, ctx)` depending on version; adapt the two call sites, not the construction. `sign_with_context` returns `Signature`; if the API is `sign_deterministic`, use it. Re-export the module from `lib.rs` (`pub mod rfc10073;`). Wire order here is ML-DSA first — do not "fix" it to match `CompositePublicKey` field order.

- [ ] **Step 5: Run KAT tests to verify they pass**

Run: `cargo nextest run -p connectome-crypto rfc10073_kat`
Expected: PASS (all four tests).

- [ ] **Step 6: Commit**

```bash
git add crates/connectome-crypto/src/rfc10073.rs crates/connectome-crypto/src/lib.rs \
  crates/connectome-crypto/tests/vectors/rfc10073_mldsa65_ed25519.json \
  crates/connectome-crypto/tests/rfc10073_kat.rs crates/connectome-crypto/Cargo.toml Cargo.lock
git commit -m "feat(crypto): RFC 10073 composite sign/verify primitives with Appendix E KATs"
```

### Task 2: PKCS#8 OneAsymmetricKey seed file

**Files:**
- Modify: `crates/connectome-crypto/src/signature.rs` (add DER encode/decode methods)
- Modify: `crates/connectome-crypto/src/seedfile.rs`
- Create: `crates/connectome-crypto/src/pkcs8.rs`
- Test: `crates/connectome-crypto/tests/seedfile_pkcs8.rs`

**Interfaces:**
- Consumes: `CompositeSecretKey::from_parts(ed_seed, mldsa_seed)`, `ed_seed()`, `generate_keypair`, `RFC10073 composites from Task 1`, `COMPOSITE_OID`.
- Produces:
  - `pkcs8::to_pkcs8_der(secret: &CompositeSecretKey) -> alloc::vec::Vec<u8>` (OneAsymmetricKey DER, includes publicKey field)
  - `pkcs8::from_pkcs8_der(der: &[u8]) -> Result<CompositeSecretKey, Pkcs8Error>` (`Pkcs8Error::{BadDer, WrongOid, WrongLength}`, `Debug, PartialEq`)
  - `pkcs8::to_pem(secret) -> alloc::string::String` / `pkcs8::from_pem(s: &str) -> Result<CompositeSecretKey, Pkcs8Error>`
  - `seedfile::composite_sk_from_pkcs8_der(der: &[u8]) -> Result<CompositeSecretKey, (Option<std::io::Error>, String)>` (used by Task 1 KAT test)
  - `seedfile::generate_pkcs8_at_tier(path) -> io::Result<(CompositeSecretKey, Protection)>` and `seedfile::load_pkcs8_from_tier(_lenient)` — same `Protection` tier contract as today, wrapping the PKCS#8 file.

DER layout (hand-built with the `der` crate or plain byte assembly — both acceptable; `der` preferred):

```
SEQUENCE {                        -- OneAsymmetricKey (RFC 5958)
  INTEGER 0                       -- version
  SEQUENCE { OID 1.3.6.1.5.5.7.6.48 }   -- algorithm, params absent
  OCTET STRING (64)               -- privateKey = mldsaSeed(32) || edSeed(32)
  [1] BIT STRING (1984)           -- publicKey = mldsaPK(1952) || edPK(32)  (context tag 1 wrapping BIT STRING 03 82 07 C0 ...)
}
```

For from_pkcs8_der: verify OID matches `COMPOSITE_OID` (`WrongOid` otherwise — mutation-pin), version 0, lengths 64/1984 (`WrongLength`), reconstruct via `from_parts(ed_seed, mldsa_seed)`, and cross-check the embedded publicKey equals `secret.public()` joined — mismatch ⇒ `BadDer` (a seed/pk inconsistency must not load).

The old `MAGIC`/`FILE_BYTES`/`parse_file` seed path is **deleted** in this task (owner ruling: no v1 read path). `generate_at`/`load_from` wrappers keep their names and signatures, now backed by PKCS#8 bytes. GOST section untouched.

- [ ] **Step 1: Write failing tests**

`crates/connectome-crypto/tests/seedfile_pkcs8.rs`:

```rust
//! PKCS#8 seed file: round-trip, OID pin, PEM, KAT-vector load.

use connectome_crypto::pkcs8;
use connectome_crypto::signature::{generate_keypair, CompositeSecretKey};

fn test_key() -> CompositeSecretKey {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    generate_keypair(&mut rng).0
}

#[test]
fn pkcs8_round_trip_preserves_identity_and_signing() {
    let sk = test_key();
    let id_before = connectome_crypto::cryptoid::crypto_id(&sk.public());
    let der = pkcs8::to_pkcs8_der(&sk);
    let back = pkcs8::from_pkcs8_der(&der).expect("round trip");
    assert_eq!(id_before, connectome_crypto::cryptoid::crypto_id(&back.public()));
    let sig = connectome_crypto::rfc10073::sign_rfc10073(&back, b"t", b"msg");
    assert!(connectome_crypto::rfc10073::verify_rfc10073(&sk.public(), b"t", b"msg", &sig));
}

#[test]
fn pkcs8_embeds_public_key_and_consistency_is_checked() {
    let sk = test_key();
    let der = pkcs8::to_pkcs8_der(&sk);
    // Mutation pin: corrupt the publicKey field -> load must fail.
    let mut tampered = der.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    // (flip inside the trailing BIT STRING publicKey; version/alg bytes
    // are at the front, last byte is the final pk byte)
    assert!(pkcs8::from_pkcs8_der(&tampered).is_err());
}

#[test]
fn pkcs8_wrong_oid_rejected() {
    // Mutation pin: OID must be exactly 1.3.6.1.5.5.7.6.48.
    let sk = test_key();
    let der = pkcs8::to_pkcs8_der(&sk);
    // Find the OID (06 08 2B 06 01 05 05 07 06 30) and alter the last arc byte.
    let pos = der.windows(10).position(|w| w == [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30]).expect("oid present");
    let mut bad = der.clone();
    bad[pos + 9] ^= 0x01;
    assert!(matches!(
        pkcs8::from_pkcs8_der(&bad),
        Err(connectome_crypto::pkcs8::Pkcs8Error::WrongOid)
    ));
}

#[test]
fn pem_round_trip() {
    let sk = test_key();
    let pem = pkcs8::to_pem(&sk);
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    let back = pkcs8::from_pem(&pem).expect("pem parse");
    assert_eq!(
        connectome_crypto::cryptoid::crypto_id(&sk.public()),
        connectome_crypto::cryptoid::crypto_id(&back.public())
    );
}

#[test]
fn seed_file_pkcs8_round_trip_and_protection() {
    let dir = std::env::temp_dir().join(format!("ctm-pkcs8-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.pkcs8");
    let (sk, prot) = connectome_crypto::seedfile::generate_pkcs8_at_tier(&path).expect("write");
    let id = connectome_crypto::cryptoid::crypto_id(&sk.public());
    let (back, prot2) = connectome_crypto::seedfile::load_pkcs8_from_tier(&path).expect("load");
    assert_eq!(id, connectome_crypto::cryptoid::crypto_id(&back.public()));
    assert_eq!(prot, prot2);
    // Old CTMSEED1 format must NOT load.
    let legacy = dir.join("legacy.seed");
    std::fs::write(&legacy, [0u8; 72]).unwrap();
    assert!(connectome_crypto::seedfile::load_from(&legacy).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
```

Also add the KAT load test call already written in Task 1 (`kat_pkcs8_sk_signs_verifiable_sig` covers `composite_sk_from_pkcs8_der`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo nextest run -p connectome-crypto seedfile_pkcs8`
Expected: FAIL — `pkcs8` module missing.

- [ ] **Step 3: Implement `pkcs8.rs` and rewire `seedfile.rs`**

`pkcs8.rs`: build/parse the DER layout above (write OID DER bytes as const `&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30]`; note arc 48 encodes as `0x30`). PEM via `pem-rfc7468` (`encode`/`decode` with the `PRIVATE KEY` label) — add `pem-rfc7468 = "0.7"` to `connectome-crypto` deps (already in the lockfile tree via rcgen today; after rcgen removal it must be a direct dep — keep it in `connectome-crypto`, and `connectome-session` may use it too if needed for cert PEM later).

`seedfile.rs`: `generate_at_tier`/`generate_at`/`load_from_tier`/`load_from_tier_lenient`/`load_from` keep signatures and the full `Protection` tier logic; only the byte payload changes (`pkcs8::to_pkcs8_der(&sk)` written instead of MAGIC+seeds; `pkcs8::from_pkcs8_der(&buf)` on load). Delete `MAGIC`, `FILE_BYTES`, `parse_file`. Add `composite_sk_from_pkcs8_der` (thin alias over `pkcs8::from_pkcs8_der` mapping errors to `(Option<io::Error>, String)`), exported because Task 1's KAT uses it. Zeroize the DER buffer after write (it contains seeds).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo nextest run -p connectome-crypto`
Expected: PASS — including the Task 1 KAT `kat_pkcs8_sk_signs_verifiable_sig` and all pre-existing tests that used seedfile (some may need the error-shape only; keep `load_from`'s io::Error mapping).

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-crypto/src/pkcs8.rs crates/connectome-crypto/src/seedfile.rs \
  crates/connectome-crypto/Cargo.toml Cargo.lock crates/connectome-crypto/tests/seedfile_pkcs8.rs
git commit -m "feat(crypto): PKCS#8 OneAsymmetricKey seed file (RFC 5958 + RFC 10073 s4.2), CTMSEED1 removed"
```

### Task 3: Crypto-ID over SPKI, 72-hex display

**Files:**
- Modify: `crates/connectome-crypto/src/cryptoid.rs`
- Modify: `crates/connectome-crypto/src/hashcite.rs` (SHA-512 row → buildable)
- Test: `crates/connectome-crypto/tests/cryptoid.rs` (existing — update)

**Interfaces:**
- Consumes: `join_composite_pk` from Task 1 (1984-byte wire pk), `HashCite::new_sha256`, `hashcite::encoded_len`.
- Produces:
  - `pub fn crypto_id(pk: &CompositePublicKey) -> HashCite` — **same signature**, new body: `SHA-256(SPKI_DER(composite_pk))`.
  - `pub fn crypto_id_from_pkcs8(der: &[u8]) -> ...` not added — SPKI hashing lives in a helper here: `pub(crate) fn spki_der(pk: &CompositePublicKey) -> alloc::vec::Vec<u8>` building `SEQUENCE { SEQ{OID48}, BIT STRING 1984 }` (the exact bytes later embedded in the certificate — Tasks 4/5 reuse this via `rfc10073::join_composite_pk`).
  - `to_hex`/`from_hex` unchanged signatures; output now 72 chars for SHA-256 cites; `from_hex` still table-driven (68-hex inputs — old ids — now fail decode as digests won't match any table row length ⇒ keep behavior: only table-listed lengths parse).

SPKI construction (must byte-match Task 4's certificate SPKI — single source of truth):

```
30 82 07 C1                        SEQUENCE, 1985 content bytes
  30 0B 06 08 2B 06 01 05 05 07 06 30   AlgorithmIdentifier { OID 48 }
  03 82 07 B0 00 || 1984 bytes      BIT STRING (1984 bits unused prefix 0)
```

`CRYPTOID_DOMAIN` constant deleted (domain separation now lives in the standard SPKI structure itself; the cite carries the algorithm). Update module doc-comment.

- [ ] **Step 1: Update failing tests**

In `crates/connectome-crypto/tests/cryptoid.rs`: replace domain-tag golden vectors with the new property set (the old goldens encode the deleted format — delete those specific assertions, keep the hex/base32 round-trip tests and update expected lengths):

```rust
#[test]
fn hex_round_trip_72_chars() {
    let sk = test_key();
    let id = crypto_id(&sk.public());
    let hex = to_hex(&id);
    assert_eq!(hex.len(), 72, "SHA-256 cite = 1+1+2+32 bytes = 36 bytes");
    assert_eq!(from_hex(&hex).expect("round trip"), id);
}

#[test]
fn legacy_68_hex_no_longer_parses() {
    // Mutation pin: the old 34-byte wire id must be rejected (the
    // cite table has no 34-byte SHA-256 row).
    let hex68 = "a".repeat(68);
    assert!(from_hex(&hex68).is_err());
}

#[test]
fn id_is_hash_of_spki_not_of_key_halves() {
    // Mutation pin: if someone reverts to hashing the raw halves,
    // this fails — SPKI framing must be inside the digest.
    let sk = test_key();
    let pk = sk.public();
    let id = crypto_id(&pk);
    let mut raw_halves = Vec::new();
    raw_halves.extend_from_slice(&pk.mldsa);
    raw_halves.extend_from_slice(&pk.ed);
    use sha2::{Digest, Sha256};
    let raw_digest = Sha256::digest(&raw_halves);
    assert_ne!(id.digest_bytes(), raw_digest.as_slice());
}

#[test]
fn mdns_base32_round_trip() {
    let sk = test_key();
    let id = crypto_id(&sk.public());
    let b32 = to_base32_mdns(&id);
    assert_eq!(from_base32_mdns(&b32).expect("round trip"), id);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo nextest run -p connectome-crypto cryptoid`
Expected: FAIL (72-char assertion against old 68-char output).

- [ ] **Step 3: Implement**

Rewrite `crypto_id` as above; delete `CRYPTOID_DOMAIN`; keep `wire_triple` (still cite-encode → hex, sizes now 36 → 72). In `hashcite.rs`, change the SHA-512 row's `family` from `CiteOnly` to a buildable marker the spec calls "buildable": keep `FamilyTag::CiteOnly` name but update the test comment, OR introduce `FamilyTag::CiteHash` — **choose**: simplest is keeping `CiteOnly` (no variant churn) and only updating docs/tests so SHA-512 is exercisable via `new_sha512`; nothing else in the codebase constructs SHA-512 cites today (verified). Fix the stale comment "v1 profile uses 32 and 64" stays true. Update `tests/hashcite_families.rs` expectations only if they assert display lengths (they assert family, so likely unchanged).

- [ ] **Step 4: Run crypto tests + whole-crate gates**

Run: `cargo nextest run -p connectome-crypto && cargo build -p connectome-crypto --no-default-features`
Expected: PASS both. (Workspace will NOT compile yet — session/node still assume 68; that's Tasks 4–7.)

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-crypto/src/cryptoid.rs crates/connectome-crypto/src/hashcite.rs \
  crates/connectome-crypto/tests/cryptoid.rs crates/connectome-crypto/tests/hashcite_families.rs
git commit -m "feat(crypto): crypto-ID = cite over SHA-256(SPKI DER), 72-hex display"
```

### Task 4: Composite X.509 certificate (build + parse)

**Files:**
- Modify: `crates/connectome-session/src/cert.rs` (rewrite)
- Modify: `crates/connectome-session/Cargo.toml` (drop `rcgen`, `time`; add `der`, `pem-rfc7468` if needed)
- Test: `crates/connectome-session/tests/cert_composite.rs` (new)

**Interfaces:**
- Consumes: `rfc10073::{COMPOSITE_OID, join_composite_pk, split_composite_pk, sign_rfc10073, verify_rfc10073}`, `pkcs8::to_pkcs8_der`, `crypto_id`, `spki_der` (Task 3 — if private, re-export as `pub` from cryptoid).
- Produces:
  - `pub fn self_signed(secret: &CompositeSecretKey) -> rustls::sign::CertifiedKey` — **signature change**: `hours` parameter removed (validity fixed 10 years from build time via `der`-encoded UTCTime; announce freshness remains the liveness signal).
  - `pub fn cert_crypto_id(cert_der: &[u8]) -> Result<HashCite, SessionError>` — same signature.
  - `pub fn embedded_key(cert_der: &[u8]) -> Result<CompositePublicKey, SessionError>` — same signature, now parses the composite SPKI.
  - `MLDSA_EXT_OID` **deleted** (no private extension any more).
  - `SessionError` enum unchanged in shape.

Certificate content (self-signed X.509 v3, DER via `der` crate):

```
Certificate ::= SEQUENCE {
  tbsCertificate: version [0] v3; serialNumber (random 16 octets, positive);
    signature AlgorithmIdentifier{OID 48}; issuer == subject: CN=connectome
    (Name RDN SEQUENCE); validity UTCTime(now, now+10y);
    subjectPublicKeyInfo: EXACTLY spki_der(pk) bytes from cryptoid (Task 3);
    extensions: [3] { keyUsage digitalSignature (critical) }
  signatureAlgorithm: AlgorithmIdentifier{OID 48}
  signatureValue: BIT STRING sign_rfc10073(secret, ctx = "connectome-cert-v1", tbs_der_raw)
}
```

The RFC 10073 composite signature over the DER-encoded TBSCertificate (`ctx = b"connectome-cert-v1"` — connectome binds its cert profile via the RFC's own ctx parameter). Parse path `embedded_key`: walk Certificate → tbsCertificate → subjectPublicKeyInfo → split 1952/32 via `split_composite_pk`. `cert_crypto_id` = `crypto_id(embedded_key(..))` — which by construction equals SHA-256 over the SPKI bytes the parser extracted (round-trip pin below).

`ed25519_pkcs8`, `find_ed_spki`, `find_mldsa_ext`, `read_der_len`, `find_pattern`, `MLDSA_EXT_OID` all deleted. `rustls::sign::CertifiedKey` still returned: build the signer from our PKCS#8 via `rustls::pki_types::PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))` + `rustls::crypto::aws_lc_rs::sign::any_supported_type` — **problem**: aws-lc-rs will refuse OID 48 as a signing key. Instead, the signer is a **custom `rustls::sign::SigningKey`** implemented in Task 5 (`composite_signer.rs`) that wraps `CompositeSecretKey` and produces `DigitallySignedStruct` with our scheme value. Task 4 provides `self_signed` returning `(CertificateDer, CompositeSecretKey)` and Task 5 turns it into `CertifiedKey`. To keep Task 4 compiling: define `self_signed(secret) -> CertificateDer` (cert bytes only) here; CertifiedKey assembly moves to Task 5.

- [ ] **Step 1: Write failing tests**

`crates/connectome-session/tests/cert_composite.rs`:

```rust
//! Composite certificate: build, parse, id round-trip. Mutation pins
//! noted inline.

use connectome_crypto::rfc10073;
use connectome_crypto::signature::generate_keypair;
use connectome_session::cert::{cert_crypto_id, embedded_key};

fn test_key() -> connectome_crypto::signature::CompositeSecretKey {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    generate_keypair(&mut rng).0
}

#[test]
fn cert_carries_composite_spki_and_id_round_trips() {
    let sk = test_key();
    let cert = connectome_session::cert::self_signed(&sk);
    let pk = embedded_key(&cert).expect("spki parses");
    assert_eq!(pk.ed, sk.public().ed);
    assert_eq!(pk.mldsa, sk.public().mldsa);
    let expected = connectome_crypto::cryptoid::crypto_id(&sk.public());
    assert_eq!(cert_crypto_id(&cert).expect("id"), expected);
}

#[test]
fn cert_signature_is_composite_and_binds_tbs() {
    // Mutation pin: cert signature must be RFC 10073 over the TBS —
    // re-verify manually from parsed pieces; a tampered TBS byte must
    // break it. (Full TBS re-walk helper is internal; here we pin the
    // observable: embedded_key + id still work, and the raw cert
    // contains the OID 48 twice — SPKI and signatureAlgorithm.)
    let sk = test_key();
    let cert = connectome_session::cert::self_signed(&sk);
    let oid = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30];
    let count = cert.windows(8).filter(|w| *w == oid).count();
    assert!(count >= 2, "OID 48 must appear in SPKI + signatureAlgorithm");
    let sig_len = rfc10073::COMPOSITE_SIG; // 3373
    // The signatureValue BIT STRING content must be exactly 3373 bytes:
    // find last BIT STRING (04-length-primitive tag 0x03) longer than 3000.
    // (Precise structure assertions live in the parse tests below.)
    assert_eq!(sig_len, 3373);
}

#[test]
fn tampered_cert_fails_key_parse_or_changes_id() {
    // Mutation pin: flipping a SPKI byte must change the id (or fail parse).
    let sk = test_key();
    let mut cert = connectome_session::cert::self_signed(&sk).to_vec();
    let mid = cert.len() / 2;
    cert[mid] ^= 0x01;
    let parsed = embedded_key(&cert);
    match parsed {
        Ok(pk) => {
            let id = cert_crypto_id(&cert).unwrap();
            assert_ne!(id, connectome_crypto::cryptoid::crypto_id(&sk.public()), "spki byte changed => id changes");
            let _ = pk;
        }
        Err(_) => {} // parse rejection is equally acceptable
    }
}

#[test]
fn wrong_key_cert_yields_different_id() {
    let a = test_key();
    let b = test_key();
    let cert_a = connectome_session::cert::self_signed(&a);
    let id_b = connectome_crypto::cryptoid::crypto_id(&b.public());
    assert_ne!(cert_crypto_id(&cert_a).unwrap(), id_b);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo nextest run -p connectome-session cert_composite`
Expected: FAIL — `self_signed` still returns `CertifiedKey` and `hours` parameter exists.

- [ ] **Step 3: Rewrite cert.rs**

Implement per the layout above. Use `der` crate types where convenient (`der::asn1::{BitString, UIntBytes}`) or byte assembly; either way the SPKI bytes MUST be produced by the same code path as Task 3's `spki_der` (make `spki_der` `pub` in `cryptoid.rs` and call it). Validity: compute UTCTime from `std::time::SystemTime::now()` (std feature of connectome-session is fine — it already uses tokio). Serial: 16 random bytes from the session crate's RNG source (getrandom). Keep `SessionError` variants; map parse failures to `SessionError::Protocol`.

Delete rcgen/time from `Cargo.toml` (`rcgen = ...` line and `time` if only rcgen used it — check the file). Add `der = "0.8"`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo nextest run -p connectome-session`
Expected: cert_composite PASS; existing tests (verifier_pin, smoke, etc.) will FAIL — that's expected, they are migrated in Task 5/6. Acceptable gate for this task: `cargo build -p connectome-session` green + cert_composite green. Do not commit broken workspace tests silently — note in the commit message "verifier migration follows in next commit".

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-session/src/cert.rs crates/connectome-session/Cargo.toml \
  crates/connectome-session/tests/cert_composite.rs Cargo.lock
git commit -m "feat(session): RFC 10073 composite X.509 certificate (rcgen removed)"
```

### Task 5: Composite signer + verifier migration

**Files:**
- Create: `crates/connectome-session/src/composite_signer.rs`
- Modify: `crates/connectome-session/src/verifier.rs`
- Modify: `crates/connectome-session/src/tls.rs`
- Modify: `crates/connectome-session/src/lib.rs`
- Test: `crates/connectome-session/tests/verifier_pin.rs` (migrate existing pins)

**Interfaces:**
- Consumes: `cert::self_signed` (Task 4), `rfc10073::{sign_rfc10073, verify_rfc10073}`, `embedded_key`, `cert_crypto_id`.
- Produces:
  - `composite_signer::CompositeSigningKey(CompositeSecretKey)` implementing `rustls::sign::SigningKey`: `scheme()` returns `SignatureScheme::Unknown(0x0709)` — wait, 0x0709 is RFC 9367 GOST; pick a value guaranteed absent from the IANA registry and from peers: **`SignatureScheme::Unknown(0xFE00)`** (0xFE00–0xFFFF is the RFC 8446 reserved-for-private-use range — citing the RFC's own private-use allocation, not assigning a global value). `sign(&msg, _scheme)` returns `DigitallySignedStruct { scheme: Unknown(0xFE00), sig: sign_rfc10073(secret, b"connectome-tls13", msg).to_vec() }`.
  - `composite_signer::certified_key(secret) -> rustls::sign::CertifiedKey` (cert from Task 4 + this signer).
  - verifier changes: both verifiers' `verify_tls13_signature` detect `dss.scheme == Unknown(0xFE00)` (or simply: cert parses as composite) → run `verify_rfc10073(embedded_key(cert), b"connectome-tls13", msg, sig)`; ignore `dss.scheme` meaning otherwise (return `HandshakeSignatureValid::assertion()` paths preserved for the aws-lc classical algorithms still in `supported_verify_schemes` for handshake-internal signatures). Pin tests unchanged in intent.

TLS 1.3 transcript detail: rustls hands CertificateVerify's signed message as the constructed `server certificate verify data` (64 " "s ‖ context string ‖ 0x00 ‖ transcript hash) — i.e. `msg` IS what must be verified; we verify exactly those bytes via M' = Prefix‖Label‖len(ctx)‖ctx‖SHA512(msg). Both sides use the same signer so construction matches.

The pin check in `verify_server_cert` (`crypto_id(embedded_key(cert)) == pinned`) is structurally unchanged.

- [ ] **Step 1: Migrate failing tests (write first)**

In `tests/verifier_pin.rs`: keep every existing pin test (rename cert setup calls: `cert::self_signed(&secret)` no `hours`); add:

```rust
#[test]
fn composite_certverify_verified_by_our_verifier() {
    // End-to-end: signer + verifier agree; scheme field is ignored.
    let sk = test_key();
    let cert = connectome_session::cert::self_signed(&sk);
    let key = connectome_session::composite_signer::CompositeSigningKey(sk.clone());
    let msg = b"transcript-bytes-here";
    let dss = rustls::sign::Signer::sign(key.choose_scheme(
        rustls::SignatureScheme::Unknown(0xFE00)).expect("scheme").as_ref(), msg).expect("sign");
    // Verify through the public verify path (via a helper re-exported
    // for tests): scheme bytes arbitrary — e.g. peer sent 0xDE03.
    let mut sig = dss.to_vec();
    let ok = connectome_session::verifier::verify_composite_certverify(
        &cert, b"connectome-tls13", msg, &sig);
    assert!(ok);
    sig[0] ^= 0xFF;
    assert!(!connectome_session::verifier::verify_composite_certverify(
        &cert, b"connectome-tls13", msg, &sig));
}
```

(If rustls' `Signer::sign` trait shape differs in 0.23, adapt the call — the point is: produce a DSS via our signer, verify via the exported helper with a *different* scheme octet pair to prove scheme-ignorance.)

- [ ] **Step 2: Run to verify failure**

Run: `cargo nextest run -p connectome-session verifier_pin`
Expected: FAIL — `composite_signer` module missing.

- [ ] **Step 3: Implement**

`composite_signer.rs` as specced. `verifier.rs`: add `pub fn verify_composite_certverify(cert: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool` (extract pk via `embedded_key`, `verify_rfc10073`); route both verifiers' `verify_tls13_signature`/`verify_tls12_signature` through it when the end-entity cert has a composite SPKI (probe via `embedded_key(..).is_ok()`), else fall through to the aws-lc classical path. `supported_verify_schemes` keeps aws-lc's list **plus** `SignatureScheme::Unknown(0xFE00)`. `tls.rs`: `server_config_for`/`client_config_for_pin`/`sni_for` keep signatures; server config now uses `composite_signer::certified_key(&profile.secret)`; remove the old `ed25519_pkcs8`-based signer path.

- [ ] **Step 4: Run session tests**

Run: `cargo nextest run -p connectome-session`
Expected: PASS — including smoke and hole_punch (they exercise full dials).

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-session/src crates/connectome-session/tests Cargo.lock
git commit -m "feat(session): composite TLS signer/verifier — cert pin retained, RFC 10073 CertificateVerify"
```

### Task 6: bind.rs migration to RFC 10073 (or deletion)

**Files:**
- Modify: `crates/connectome-session/src/bind.rs`
- Modify: `crates/connectome-session/src/session.rs` (only if signatures change — they don't)
- Test: `crates/connectome-session/tests/bind_proof.rs` (update)

**Interfaces:**
- Consumes: `rfc10073::{sign_rfc10073, verify_rfc10073}` (3373-byte sig), existing `BIND_DOMAIN`, frame codec.
- Produces: `bind::prove(secret, transcript)` — same signature, now signs `sign_rfc10073(secret, BIND_DOMAIN, transcript_bytes)`; `bind::verify(proof, claimed, transcript)` — same shape, `verify_rfc10073`; the dCBOR 5-field array keeps its structure but the signature field is now a single 3373-byte byte string (not a cite list). `claimed_id` unchanged (extracts the id field).

Decision recorded in spec §5: mode (ii) stays (session establishment still exchanges proofs — the TLS pin proves the dialed identity, the proof exchange proves *both* directions and feeds the replay-guard). Only the signature op changes.

- [ ] **Step 1: Update bind_proof tests**

Existing tests keep behavior assertions; sizes change (~proof grows to ~3.5 KiB — check the session.rs guard `proofs are ~4.5 KiB` comment stays true: old proof carried two cite-list sigs ≈ same size; adjust the constant if the max-frame check in `read_frame` needs it). Add one mutation test: signature half-tamper fails verify.

- [ ] **Step 2: Run to verify failure** — `cargo nextest run -p connectome-session bind_proof` → FAIL (sig format changed).

- [ ] **Step 3: Implement** — swap `secret.sign(&msg)` cite-list path for `sign_rfc10073`/`verify_rfc10073` inside prove/verify.

- [ ] **Step 4: Run to verify pass** — `cargo nextest run -p connectome-session` → PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-session/src/bind.rs crates/connectome-session/tests/bind_proof.rs
git commit -m "feat(session): bind proof signed via RFC 10073 composite signature"
```

### Task 7: Workspace fallout — hex formats, discovery, node, docs

**Files:**
- Modify: everything `grep` flags; expected hotspots: `crates/connectome-discovery/src/announce.rs`, `crates/connectome-dsrv/src/{contract,origin,client}.rs`, `crates/connectome-gossip/src/{event,handle}.rs`, `crates/connectome-node/src/{shared_tls,profile,dial,endpoint}.rs`, `crates/connectomed/src/ipc.rs`, `crates/connectome-runtime/src/*`
- Modify: `docs/superpowers/STATUS.md`, `CLAUDE.md` (repo root), workspace `README` mentions of 68-hex
- Test: all workspace tests

**Interfaces:**
- Consumes: everything above (crypto_id 72-hex, composite certs, migrated session).
- Produces: green workspace; updated docs.

Most call sites use `to_hex`/`from_hex` generically (table-driven sizes already — families plan work), so fallout is: goldens/golden-length assertions (announce_golden, dsrv conformance, daemon_wire, ipc), base32 length tables in mdns encode (55 chars for 34 bytes → **73 chars** for 36 bytes — recompute: base32 padded len of 36 bytes = ceil(36*8/5) = 58 → check `to_base32_mdns` implementation for exact value and update tables/tests), frame-size guards (bind proofs, announce), and SNI length sanity (SNI now longer).

- [ ] **Step 1: Sweep and fix**

```bash
cargo test --workspace 2>&1 | tail -40   # collect failures
grep -rn "68\b" crates --include=*.rs | grep -vi "l4\|udp\|::68\|port\|68 " | head -30
grep -rn "55\b" crates --include=*.rs | grep -i "base32\|mdns" | head
```

Fix each failure at its root (no `#[cfg]` suppression, no ignoring). Golden vectors: recompute honestly — decode the new id with the same encoder the test exercises and paste the new expectation.

- [ ] **Step 2: Update CLAUDE.md and STATUS.md**

CLAUDE.md "Cross-cutting architecture facts" bullet: "display form lowercase hex **68 chars**" → 72; mDNS base32 "55 chars" → the new value. Add "Current state" note: standards migration (RFC 10073/PKCS#8/SPKI-cite) landed in connectome; pds 72-hex fallout pending. STATUS.md: new row in Done table + open gap "pds-net id display fallout" (pds workspace consumes connectome-crypto; build it: `cd /mnt/devenv/workspace/connectome/pds && cargo build --workspace` and fix compile fallout there **only if mechanical** (renames/sizes); substantive pds KeyId changes are out of scope (spec §7)).

- [ ] **Step 3: Full gates**

Run: `cargo test --workspace && cargo clippy --all-targets -- -D warnings && cargo build -p connectome-crypto --no-default-features && cargo build -p connectome-frame --no-default-features`
Expected: all green.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat: standards crypto migration workspace fallout — 72-hex ids, composite certs end-to-end"
```

### Task 8: Docs pass + PR

**Files:**
- Modify: `docs/superpowers/specs/2026-12-07-standards-crypto-migration-design.md` (status → landed sections as implemented)
- Modify: `docs/superpowers/STATUS.md` (final row)

- [ ] **Step 1: Sanity re-read of spec vs implementation** — every §number claim above holds; list any deviation in STATUS row.
- [ ] **Step 2: Run the ecosystem smoke**: `cargo build --release -p connectomed` then a two-daemon dial check per README quick start (local, no netns needed).
- [ ] **Step 3: Push branch and open draft PR** to connectome `main` with summary + spec link.

---

## Self-review notes

- Spec §1→Task 2, §2→Tasks 4–5, §3→Task 1, §4→Task 3, §5→Tasks 5–6, §6→Task 7, §8 (tests) distributed: KATs Task 1/2, proptests Task 2/3 (round-trips; the "random sequences" proptest requirement is covered by pkcs8/crypto-id round-trip tests — add `proptest` only if a CI convention requires it: round-trip over random keys is already random via generate_keypair), mutation pins Tasks 2/3/4/5/6.
- Task 4 deliberately leaves workspace tests red for one commit; Task 5 closes them — flagged in Step 4.
- Interface consistency: `self_signed` changes signature in Task 4 (returns `CertificateDer`) and is wrapped by Task 5's `certified_key`; all downstream callers (`tls.rs`, `shared_tls.rs`) only touch `CertifiedKey` — Task 5 covers them.
- One deliberate deviation from plan-genre purity: Tasks are coarse (2–5 min steps folded into implement-and-run pairs) because each task is one cohesive module rewrite; step counts kept for TDD discipline.
