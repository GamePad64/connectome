# Crypto-ID Families Implementation Plan — tabulated cites, Gost2012, crypto-agility

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans
> (controller-inline is the standing rule; no implementer subagents) to implement
> this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The family mechanism lands — cite-profile table, `CryptoId` enum,
`required_entries(family)` — and Gost2012 rides it as the first passenger
(feature `gost`), proving the agility law the stack claims.

**Architecture:** Stepwise per spec §8: (1) tabulation — behavior-neutral,
table replaces hardcoded sizes; (2) signature policy — `required_entries`
replaces hardcoded {−19,−49}; (3) GOST key type + `"gost1"` seedfile behind
`gost`; (4) `CryptoId::Gost2012` — Streebog domain, bind-proof dispatch;
(5) Announce v3 — family-tagged pubkey with legacy-default; (6) generic doors.
Key types stay concrete (no generics) — only `CryptoId` is family-generic.

**Tech Stack:** Rust 2024, dCBOR, existing `gost` feature (kuznyechik,
streebog crates), proptest. **No new workspace deps.** The GOST R 34.10-2012
signature is implemented in-house (RFC 7091 curves, GOSTR3410-2012 param
set A) inside `connectome-crypto/src/gost.rs` — crates.io has no maintained
34.10 signature crate (spec §8.3's named risk resolved per its worst-case
clause; kuznyechik/streebog stay as the block/hash primitives).

**Spec:** `docs/superpowers/specs/2026-11-14-cryptoid-families-design.md` —
the plan argues from it; read both.

## Global Constraints

- Inherited v1 laws (spec §1): every algorithm cited (registry tag, value);
  unknown cite → hard error, never guess; disjoint hash spaces; signatures
  verify when *every* cited entry verifies.
- **Wire form of a cite never changes**: `registry-byte ‖ zigzag-LEB128(value)
  ‖ digest`; **no length field** — the table is the single source of truth.
- **PqV1's domain separator does not change** (`connectome-cryptoid-v1`);
  new families derive `"connectome-cryptoid-v1/" + NAME`.
- Key types stay concrete per family; `CompositePublicKey` remains the PqV1
  key (pds/meshveil unaffected); only `CryptoId` is family-generic.
- The cite inside the ID is the family discriminator — **no family tag byte
  on the wire of a cite**. Announce v3 carries an explicit `pubkey_family`
  u8 (the pubkey bytes are not self-describing).
- Cross-family sessions never built: PqV1-only refuses Gost2012 peers and
  vice versa (enclave rule); admission checks family wherever it checks
  identity.
- Steps 1–2 land **default features only**; steps 3–6 ride `gost`.
- Gates: default-feature `cargo test --workspace` green; `--features gost`
  additional gate, clippy on both; no_std gates stay green.
- `mDNS` label law: 34-byte cites only (55 base32 chars); longer families
  PX/dsrv/DHT-only.
- Mutation-pins per workspace convention: every security-relevant test
  proven able to fail when its guard is removed.

## Review Focus

1. **Table is the only length authority** — any new cite length must come
   from the table, never hardcoded: a test adds a table row and proves
   `encoded_len()`/`from_hex` follow it (Task 1).
2. **Domain separation across families** — the same key bytes under PqV1
   vs Gost2012 must produce different IDs (domain separator works); pinned
   by a proptest (Task 4).
3. **Cross-family bind refusal** — a Gost2012 proof against a PqV1-only
   verifier is refused **named**, and vice versa; mutation-pinned (Task 4).
4. **Announce family/pubkey mismatch** — announce claims PqV1 family but
   carries 64-byte GOST key bytes → named refusal at `bind_check`
   (Task 5).
5. **Legacy announce decode** — absence of the family field ⇒ PqV1, and
   every shipped record still decodes; the wire-break exception (v3 adds
   an element, so old decoders refuse — that break is deliberate and the
   spec's legacy-default means *within v3 decoders* absence ⇒ PqV1)
   (Task 5).

---

### Task 1: Cite table — `FamilyTag`, tabulated `PROFILE_HASHES`, `encoded_len()`

**Files:**
- Modify: `crates/connectome-crypto/src/hashcite.rs`, `crates/connectome-crypto/src/cryptoid.rs`
- Test: `crates/connectome-crypto/tests/hashcite_families.rs` (new)

**Interfaces:**
- Consumes: existing `PROFILE_HASHES: &[(i64, usize)]`, `profile_len`,
  `HashCite::decode` (CoseAlg-only dispatch today), `RegistryTag::{CoseAlg,
  Tls}`, `SHA256_COSE=-16`, `SHA512_COSE=-44`.
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum FamilyTag { PqV1,
    #[cfg(feature = "gost")] Gost2012, CiteOnly }`
  - `struct ProfileRow { cite: (RegistryTag, i64), len: usize, family:
    FamilyTag }` (private) and `const PROFILE: &[ProfileRow]` — rows
    `((CoseAlg, -16), 32, PqV1)`, `((CoseAlg, -44), 66, CiteOnly)`,
    `((Tls, 0xC103), 32, Gost2012)` behind `#[cfg(feature = "gost")]`.
  - `pub fn encoded_len(cite: &(RegistryTag, i64)) -> Option<usize>`
    (public table lookup).
  - `HashCite::decode` dispatches by `(registry, value)` through the table
    (accepts `Tls 0xC103` rows too, not just CoseAlg).
  - `cryptoid::from_hex` becomes table-driven: expected hex length =
    `2 × encoded_len(claim)`; parses 68 **and** 132 (SHA-512 cite);
    `to_hex` unchanged (encodes whatever the cite is).
  - `HashCite::family(&self) -> FamilyTag`.

- [ ] **Step 1: Write failing tests** (`crates/connectome-crypto/tests/hashcite_families.rs`):

```rust
//! Family table (families plan Task 1): the table is the only length
//! authority; SHA-512 path round-trips end to end.

use connectome_crypto::hashcite::HashCite;
use connectome_crypto::registry::{RegistryTag, CodecError};
use connectome_crypto::cryptoid;

#[test]
fn sha512_cite_encodes_66_and_decodes() {
    let cite = HashCite::new_sha512(&[9u8; 64]);
    let mut buf = [0u8; 128];
    let n = cite.encode(&mut buf).unwrap();
    assert_eq!(n, 66, "SHA-512 cite = 1 + leb(-44) + 64");
    let (back, consumed) = HashCite::decode(&buf[..n]).unwrap();
    assert_eq!(consumed, 66);
    assert_eq!(back, cite);
    assert_eq!(back.family(), connectome_crypto::hashcite::FamilyTag::CiteOnly);
}

#[test]
fn from_hex_accepts_132_char_sha512_cite() {
    let cite = HashCite::new_sha512(&[1u8; 64]);
    let hex = cryptoid::to_hex(&cite);
    assert_eq!(hex.len(), 132);
    let back = cryptoid::from_hex(&hex).expect("table-driven from_hex");
    assert_eq!(back, cite);
    // 68-char check on a 132-cite still refuses (truncated cite).
    assert!(cryptoid::from_hex(&hex[..68]).is_err());
}

#[test]
fn unknown_cite_is_hard_error() {
    // CoseAlg value not in the table.
    let bytes = {
        // registry 1 (CoseAlg), zigzag(777) = 0xF2 0x0C, 32 zero digest
        let mut b = vec![1u8, 0xF2, 0x0C];
        b.extend_from_slice(&[0u8; 32]);
        b
    };
    assert!(matches!(
        HashCite::decode(&bytes),
        Err(CodecError::UnknownAlgorithm(1, 777))
    ));
}

#[test]
fn family_of_pqv1_id_is_pqv1() {
    let cite = HashCite::new_sha256(&[2u8; 32]);
    assert_eq!(cite.family(), connectome_crypto::hashcite::FamilyTag::PqV1);
}

#[test]
fn encoded_len_lookup_matches_encode() {
    let cite = HashCite::new_sha512(&[3u8; 64]);
    let mut buf = [0u8; 128];
    let n = cite.encode(&mut buf).unwrap();
    let alg = cite.alg();
    assert_eq!(
        connectome_crypto::hashcite::encoded_len(&(alg.registry, match alg.value {
            connectome_crypto::registry::CiteValue::Int(v) => v,
            _ => unreachable!(),
        })),
        Some(n)
    );
}
```

- [ ] **Step 2: Run to verify it fails** — `cargo test -p connectome-crypto
  --test hashcite_families` → FAIL (no `FamilyTag`, `decode` rejects
  non-CoseAlg, `from_hex` fixed at 68).

- [ ] **Step 3: Implement** in `hashcite.rs`:
  - Replace `PROFILE_HASHES`/`profile_len` with `ProfileRow`/`PROFILE`
    (rows above; Gost2012 row behind `cfg`).
  - `HashCite::decode`: keep `registry != CoseAlg && registry != Tls` →
    `UnknownAlgorithm`; look the row up by `(registry, v)` — not by COSE
    alone; construct via the row's len (32 → `new_sha256`-style internal,
    64 → sha512; the internal constructor stays alg-cited by the row).
    The internal fixed-alg constructors `new_sha256/new_sha512` stay as
    they are (they hard-cite their algorithm — unchanged).
  - Add `FamilyTag`, `encoded_len`, `HashCite::family` (row lookup by
    `self.alg()`).
  - `cryptoid.rs::from_hex`: accept `len == 2*encoded_len` for any table
    cite (68 or 132 today); keep lowercase-hex decode; error stays
    `InvalidInput`.

- [ ] **Step 4: Run to verify it passes** — the new suite + the full
  crypto crate suite.

- [ ] **Step 5: Sweep hardcoded sizes** — grep `\b34\b`/`68`/`55`-assuming
  sites in `bind.rs` (triple len check → `encoded_len` of the claimed
  cite), `dsrv/origin.rs` (path-key check), keep `dsrv/contract.rs::
  parse_key` at hex68 **for now** (Task 6 generalizes it). Behavior
  neutral: `cargo test -p connectome-session -p connectome-dsrv`.

- [ ] **Step 6: Commit** — `feat(crypto): cite profile table, FamilyTag, encoded_len — table is the only length authority`

---

### Task 2: Signature policy — `required_entries(family)`

**Files:**
- Modify: `crates/connectome-crypto/src/signature.rs`
- Test: `crates/connectome-crypto/tests/signature_families.rs` (new)

**Interfaces:**
- Produces:
  - `pub fn required_entries(family: FamilyTag) -> &'static [AlgCite]` —
    `PqV1 → [{CoseAlg,-19}, {CoseAlg,-49}]`; `Gost2012 → [{Tls,0x0709}]`
    (cfg `gost`).
  - `verify_list` keeps its PqV1 behavior but routes through the policy:
    internally `verify_for_family(msg, list, pk, FamilyTag::PqV1)` public
    behind `gost`; PqV1 result identical.

- [ ] **Step 1: Failing test** (`signature_families.rs`): `required_entries(
  FamilyTag::PqV1)` equals `[{CoseAlg,-19},{CoseAlg,-49}]` in order;
  a `SignatureList` from `CompositeSecretKey::sign` satisfies exactly
  those entries; `verify_list` still true for a signed msg, false for a
  mutated msg (existing behavior pinned through the new path).

- [ ] **Step 2: RED** → **Step 3: implement** (constant table + reorder
  `verify_list`'s checks to consult `required_entries`) → **Step 4:
  GREEN** (crypto suite + workspace untouched suites).

- [ ] **Step 5: Commit** — `feat(crypto): required_entries(family) — signature policy table replaces hardcoded {−19,−49}`

---

### Task 3: GOST keys — 34.10-2012 in-house, `"gost1"` seedfile (feature `gost`)

**Files:**
- Modify: `crates/connectome-crypto/src/gost.rs` (signature + keypair),
  `crates/connectome-crypto/src/seedfile.rs` (`"gost1"` format)
- Test: `crates/connectome-crypto/tests/gost_keys.rs` (new, `cfg(feature)`

**Interfaces:**
- Produces (all `#[cfg(feature = "gost")]`):
  - `pub struct GostPublicKey([u8; 64])` (two 32-byte little-endian
    coordinates), `pub struct GostSecretKey([u8; 32])` (seed scalar).
  - `gost::generate_keypair(rng) -> (GostSecretKey, GostPublicKey)`
  - `gost::sign(sk, msg) -> [u8; 64]`, `gost::verify(pk, msg, sig) -> bool`
    — GOST R 34.10-2012-256, RFC 7091 sign/verify over curve
    GostR3410-2012-256-paramSetA (RFC 7836 §5 curve id
    id-tc26-gost-3410-12-256-paramSetA), hash = Streebog-256 of msg.
  - seedfile: `generate_gost_at(path)`, `load_gost_from(path)` — file
    magic `"gost1"` + 32-byte seed; same 0600/tier laws as the composite
    file.
- In-house implementation scope (the named risk): RFC 7091 defines the
  signature over ECDSA-GOST: hash h = Streebog-256(msg); e = h mod q;
  k random in [1,q-1]; R = k·P; r = R.x mod q; s = (k·e + d·r) mod q;
  verify: v = e⁻¹ mod q; z1 = s·v, z2 = (q−r)·v; C = z1·P + z2·Q; R = C.x
  mod q; valid iff R = r. Curve paramSetA constants (RFC 7836):
  p = 2²⁵⁶ − 189, q, a=−3 mod p, and the standard base point — copied as
  hex constants from RFC 7836 into `gost.rs` with the RFC cited in a
  comment. Modular arithmetic via `crypto-bigint` if already in the
  tree, else raw `[u64; 4]` limb helpers in `gost.rs` (no new crates —
  implement modmul/modsub/modinv via extended Euclid in ~120 lines).

- [ ] **Step 1: RFC 7836 vector test first** — sign/verify against at
  least one published RFC 7091/7836 test vector if available; otherwise
  self-consistency + cross-check properties: verify(sig) true;
  flipping one signature byte → false; flipping one message byte →
  false; two sign calls with different rng → different sigs (e is
  randomized k — 34.10 uses random k, unlike deterministic Ed25519).
  **Named risk acceptance**: without a published vector, correctness
  rides (a) the RFC formulas verbatim, (b) property tests, (c) the
  interop check landing when a second implementation appears — stated
  in the test module doc, not hidden.

- [ ] **Step 2: RED** — `cargo test -p connectome-crypto --features gost
  --test gost_keys` → FAIL (no functions).

- [ ] **Step 3: Implement** — keygen (scalar seed → d mod q, pubkey =
  d·P), sign/verify per RFC 7091 above; seedfile `"gost1"`.

- [ ] **Step 4: GREEN + gates** — default suite untouched
  (`cargo test --workspace`), gost suite green, no_std gate untouched
  (gost never in default).

- [ ] **Step 5: Commit** — `feat(crypto,gost): GOST R 34.10-2012-256 keys + signatures (RFC 7091, paramSetA), "gost1" seedfile`

---

### Task 4: `CryptoId::Gost2012` — domain, bind-proof dispatch, enclave law

**Files:**
- Modify: `crates/connectome-crypto/src/cryptoid.rs` (enum + gost id),
  `crates/connectome-session/src/bind.rs` (dispatch)
- Test: `crates/connectome-session/tests/bind_families.rs` (new, gost)

**Interfaces:**
- Consumes: Task 1 `FamilyTag`, Task 3 gost keys.
- Produces:
  - `pub enum CryptoId { PqV1(HashCite), #[cfg(gost)] Gost2012(HashCite) }`;
    `CryptoId::family()`, `CryptoId::cite()`.
  - `cryptoid::gost_id(pk: &GostPublicKey) -> HashCite` — Streebog-256 over
    the 64 key bytes, cite `(TLS, 0xC103)`.
  - `gost::proof_domain()` = `"connectome-cryptoid-v1/gost2012"` — the
    **bind-proof** domain for the GOST family (spec §2: new families
    derive from v1 + NAME; note the bind domain stays
    `connectome-bind-v1` — it is the proof envelope, the family domain
    rides in the signed message).
  - `bind::prove_for(family, secret_bytes, pk_bytes, id, transcript)` —
    family-generic prove core; `prove()` stays as the PqV1 wrapper
    (signature-identical output).
  - `bind::verify` gains the dispatch: parse the claimed ID cite →
    family via Task 1's table → check pubkey length per family →
    recompute name hash per family law (PqV1: SHA-256 over composite
    key bytes; GOST: Streebog-256 over 64 bytes) → check
    `required_entries(family)` → PqV1-only verifier refuses GOST proof
    with `SessionError::Auth` (named).

- [ ] **Step 1: Failing tests** (`bind_families.rs`, `#![cfg(feature =
  "gost")]`):
  - `gost_bind_roundtrip`: GOST node proves over a transcript, gost-aware
    verifier accepts; `claimed_id` parses the GOST cite.
  - Mutation pins (spec §7.3): (a) **domain pin** — a GOST proof signed
    under `"connectome-bind-v1"` (the PqV1 envelope domain) must fail
    (the family domain is covered by the signature); (b) **cross-family
    refusal** — a PqV1-only verifier (test constructs the verifier with
    `expected` family PqV1) refuses a Gost2012 proof with `Auth`; (c)
    **wrong-hash pin** — GOST pubkey whose ID cite was computed with
    SHA-256 instead of Streebog → refused (bind_check/hash law).
  - **Disjointness proptest** (spec §7.1): for random key bytes, `gost_id
    (bytes) ≠ crypto_id(bytes-as-composite-pk)` — domain separator works.

- [ ] **Step 2: RED** → **Step 3: implement** → **Step 4: GREEN**; run the
  session crate's existing suite (no regression on PqV1 proofs).

- [ ] **Step 5: Commit** — `feat(session,gost): CryptoId::Gost2012 — Streebog domain, family dispatch in bind verify, enclave refusals (mutation-pinned)`

---

### Task 5: Announce v3 — family-tagged pubkey

**Files:**
- Modify: `crates/connectome-discovery/src/announce.rs`
- Test: `crates/connectome-discovery/tests/announce.rs` (append)

**Interfaces:**
- Consumes: Task 4 dispatch; existing 10-element Announce (plan 9 shape).
- Produces: **Announce v3 — 11-element array**, inserting after the cites:
  `pubkey_family: u8` (0 = PqV1, 1 = Gost2012 [cfg gost]) —
  ```
  [crypto_id, cert_hash, pubkey_family u8, pubkey bytes,
   addresses, relays, roles, signed_at, ttl, realms, sig]
  ```
  Wait — plan 9 put realms at 7; **v3 inserts `pubkey_family` at index 2
  and shifts everything else**, final order:
  `[id, cert_hash, pubkey_family, pubkey, addresses, relays, roles,
  signed_at, ttl_secs, realms, sig]`. `pubkey: CompositePublicKey`
  becomes `pubkey_bytes: Vec<u8>` (family-blind storage; PqV1 callers
  construct from `CompositePublicKey` via a helper
  `Announce::pqv1(...)`).
- Binding check: `family.bind_check(family, pubkey_bytes, crypto_id)` —
  PqV1 re-derives SHA-256(ed‖mldsa); GOST re-derives Streebog-256;
  unknown family u8 or length mismatch → named refusal.
- **Signature**: `signing_preimage` covers the family field like any
  other; PqV1 records keep two-entry SignatureList.
- Legacy: absence of the family field ⇒ decode-refused (wire break) —
  **but** the spec's legacy-default means within v3 the *absence marker*
  rule applies to... *(self-review note: spec §5 says "absence of family
  field ⇒ PqV1"; the positional-array convention cannot express absence —
  this is a map-ism. Ruling: v3 is strict-positional 11 elements; the
  "legacy ⇒ PqV1" clause applies to `pubkey_family = 0` being the
  today-shipped value, so every shipped construction is unchanged
  behaviorally. This ruling is recorded in the plan; the spec clause
  resolves to the same behavior.)*

- [ ] **Step 1: Failing tests** (append to announce tests):
  - v3 roundtrip (family 0, composite key) — `realms`-test style.
  - Mutation pin: family=1 (gost, cfg-gated test) with 64-byte key and
    matching GOST ID → bind_check passes; family=1 with a 1952+32-byte
    composite key → named refusal (Review Focus 4).
  - 10-element record decode-refused (wire break pin, realms-test style).
  - Preimage covers the family field (flip family u8 at decode/encode
    level → verify false).
- [ ] **Step 2: RED** → **Step 3: implement** (decode strict-11; the
  `pubkey` field becomes bytes + family; all in-tree constructors via
  `Announce::pqv1(...)`) → fix all literal sites (publisher, tests,
  meshveil daemon — same sweep as plan 9) → **Step 4: GREEN** workspace.
- [ ] **Step 5: Commit** — `feat(discovery): Announce v3 — family-tagged pubkey (wire break 10→11), binding check per family`

---

### Task 6: Doors — dsrv path keys, IPC, mDNS law statement

**Files:**
- Modify: `crates/connectome-dsrv/src/contract.rs` (parse_key →
  table-driven), `crates/connectome-crypto/src/cryptoid.rs` (door docs)
- Test: `crates/connectome-dsrv/tests/conformance.rs` (append)

**Interfaces:**
- Produces: `parse_key` accepts any **table-listed** cite hex length (68
  today; 132 when SHA-512 cites land) — still lowercase-hex strict;
  the shipped contract remains hex68 (both families fit); mDNS law
  documented in `cryptoid.rs` doc comment: base32 label only for
  34-byte cites, longer families PX/dsrv/DHT-only.

- [ ] **Step 1: Failing test** — a 132-char hex path key round-trips
  (store → get) with a synthetic SHA-512-cited record (the cite-only row
  makes the record constructible); a 68-char one still works; wrong
  lengths refuse.
- [ ] **Step 2: RED** → **Step 3: implement** (parse_key consults
  `encoded_len` by trying table lengths) → **Step 4: GREEN** (dsrv suite
  + workspace).
- [ ] **Step 5: Commit** — `feat(dsrv): path keys parse any table-listed cite length (spec §3 doors)`

---

### Task 7: Gates + STATUS

- [ ] **Step 1:** default gates: `cargo test --workspace`,
  `clippy --all-targets -- -D warnings`, no_std leaves.
- [ ] **Step 2:** gost gates: `cargo test --workspace --features
  connectome-crypto/gost` (feature unification via the crypto crate's
  feature name — check the workspace invocation lands the cfg; if the
  feature is crate-local, run `cargo test -p connectome-crypto -p
  connectome-session -p connectome-discovery --features ...` individually),
  clippy with gost on.
- [ ] **Step 3:** STATUS: families plan → Done table with commit hash;
  PRINCIPLES audit row 4 updates (hardcoded key → tabulated families,
  Gost2012 first passenger).
- [ ] **Step 4: Commit** — `docs: families plan landed — principle 4 audit row closed`

---

## Post-plan notes

- **Successor records** (family change ⇒ successor record) stay out —
  spec §6 one-liner; own plan later.
- **meshveil/pds**: untouched (PqV1 deployments; `wire_id_34` valid —
  both families 34 bytes). The plan does not bump them.
- **IPC**: no new fields (spec §5); `connectomectl dial` already uses
  `cryptoid::from_hex` — Task 1's generic door flows through.
