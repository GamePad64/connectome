# Crypto-ID families: tabulated cites, the Gost2012 family, and crypto-agility

**Date:** 2026-11-14
**Status:** design approved in conversation; plan pending
**Supersedes:** nothing; extends §3.0–§3.4 and §11.1 of the v1 design
(`2026-10-15-connectome-v1-design.md`)

## 1. Purpose and the agility law

The Gost2012 family is the first proof of a property the stack claims but
has never exercised: **crypto-agility** — a new algorithm family enters
the ID space without structural rewrites. The deliverable of this design
is the family mechanism; GOST R 34.10-2012 + Streebog-256 is merely its
first passenger.

One sentence: **a family names its keys, its name-hash, and its own
disjoint ID space; the wire cites say which.**

Inherited unchanged from the v1 spec:

- Connectome invents no algorithm identifiers — every algorithm is cited
  as (registry tag, value); sizes are properties of the cited algorithm.
- Unknown (tag, value) → hard error, never a guess (§3.0).
- Different hash algorithms produce disjoint ID spaces (§3.1).
- Signatures verify when *every* cited entry verifies (§3.2).

## 2. Families (Section 1 of the conversation design)

A **family** is a profile marker binding three facts:

| Family | Keys | Name hash | ID cite | Triple | Hex |
|---|---|---|---|---|---|
| `PqV1` (existing, default) | Ed25519 + ML-DSA-65 | SHA-256 | `(COSE, -16, 32B)` | 34 B | 68 |
| `Gost2012` (new, feature `gost`) | GOST R 34.10-2012-256 | Streebog-256 | `(TLS, 0xC103, 32B)` | 36 B | 72 |

*(Correction 2026-11-20, post-implementation: the original table said
34 B / 68 hex for Gost2012 — wrong arithmetic. The TLS value 0xC103
zigzags to `0x18206`, a **3-byte** LEB128 varint, so the cite is
`1 + 3 + 32 = 36` bytes / 72 hex chars. The wire cite form is
unchanged; only this table's arithmetic was fixed. mDNS label =
58 base32 chars, still within the 63-byte DNS limit.)*

The Streebog cite follows the §11.1 suite-id law: Streebog, Kuznyechik,
Magma and MGM have no standalone IANA identifiers — GOST lives in the
registries only as compositions (RFC 9367 suites `0xC103`–`0xC106`,
SignatureSchemes `0x0709`–`0x070F`). The name-hash cite is the TLS suite
id `(TLS, 0xC103)` — the recommended Kuznyechik-MGM-L suite, which names
Streebog-256 as its KDF hash. One citation, one source of truth.

Consequences stated plainly:

- The **domain separator of PqV1 does not change** (`connectome-cryptoid-v1`,
  un-versioned by profile name). Existing IDs keep their bytes; the
  asymmetry (PqV1's domain does not echo its profile name) is accepted so
  no deployed network breaks. New families derive
  `"connectome-cryptoid-v1/" + NAME` (`…-v1/gost2012`).
- Key types stay **concrete per family** — no generics. `CompositePublicKey`
  is the PqV1 key (name kept, pds and meshveil unaffected); Gost2012 adds
  its own 64-byte public key type (two 32-byte coordinates) and 64-byte
  signature. What becomes family-generic is `CryptoId`, not the keys:

```rust
pub enum CryptoId {
    PqV1(HashCite),
    #[cfg(feature = "gost")]
    Gost2012(HashCite),
}
```

- The discriminator is the cite inside the HashCite (`COSE -16` vs
  `TLS 0xC103`) — no family tag byte on the wire (§3.0 stands; a separate
  tag would duplicate the cite's authority and admit contradictions).
- `CryptoId::family()` → `FamilyTag` (a compact u8 enum) — the value
  announce records carry (§5 below). The announce field tags *the public
  key bytes*, which are not self-describing; the ID cite tags itself.
  The §3.0 «no family tag» rule governs the cite, not the key.

## 3. Wire forms and text doors (Section 2)

**The cite's wire form does not change:**
`registry-byte ‖ zigzag-LEB128(value) ‖ digest`. **No length field is
added.** Digest length is a property of the cited algorithm, resolved by
the decode table — the table stays the single source of truth. An
explicit length byte would duplicate that fact, cost a byte on every ID
on the wire, and create a new failure class (len/value contradiction)
without freeing any reader from the table: every reader validates the
cite against the table anyway.

**Tabulation (the actual large-size support):** readers stop assuming
fixed sizes and ask the table.

- `PROFILE_HASHES` grows from `[(cose, len)]` to records
  `{ cite: (RegistryTag, i64), len: usize, family: FamilyTag }`:
  `((COSE, -16), 32, PqV1)`, `((COSE, -44), 66, cite-only)`,
  `((TLS, 0xC103), 32, Gost2012)`. The SHA-512 row exists so the
  66-byte path is real and tested; it is **not** an ID family — no
  `CryptoId` variant constructs from it (cite-only rows are named in
  the table and rejected at the `CryptoId` layer). The row serves
  cert-hash cites of SHA-512 algorithms, successor-record sizing, and
  the proof that long cites round-trip.
- `HashCite::encoded_len()` (table lookup) and strict
  `decode`-consumes-everything remain the law. Callers allocate from
  `encoded_len()`; the `[0u8; 34]` fixed buffers go away.
- Text doors become table-driven: `cryptoid::from_hex` parses any
  table-listed length (the cite's total defines the expected hex length;
  68 for both current families, 132 for a future 66-byte cite). The
  fixed `from_hex68`/`to_hex` survive as PqV1-era named doors where a
  fixed size is part of a contract; general doors take any family.
- **dsrv path key** `/v1/kv/<hexN>`: servers accept any table-listed
  length, distinguishing by hex-char count; the today-shipped contract
  is hex68 for PqV1 and hex72 for Gost2012 (the earlier "both current
  families fit hex68" repeated the arithmetic error above). The mDNS
  label form is defined only for cites whose base32 fits the 63-byte
  DNS label limit (PqV1: 55 chars; Gost2012: 58 chars — both fit; a
  66-byte cite's 106 does not). Families whose labels exceed the limit
  are PX/dsrv/DHT-only — no mDNS announce. These two rules are stated now so the first long
  family lands without a wire-format debate.
- **IPC**: `connectomectl dial <hex>` parses any table-listed length;
  replies stay family-blind strings.

## 4. Sessions: TLS baseline, GOST authority (Section 3)

Every QUIC handshake — every family's — runs on the rustls baseline:
self-signed PqV1 certificate, verifier pin at the TLS layer where a pin
is known. rustls/aws-lc cannot do GOST R 34.10; the GOST family's key
authenticates at the **application layer**, riding the existing binding
mode (ii) machinery:

- The bind proof (`bind.rs`, five positional CBOR fields, exporter-bound
  transcript, replay-impossible) stays structurally identical. What
  changes: its SignatureList carries the family's required entries —
  `PqV1: {COSE -19, COSE -49}` (today's both-halves law),
  `Gost2012: {TLS 0x0709}` — and field 4 carries the family's public key
  bytes.
- Accept-side verification gains one dispatch: parse the ID cite →
  family → recompute the name hash per family law → check the required
  signature entries. Unknown cite, wrong hash, or bad signature: named
  refusal, as today.
- `cert.rs embedded_key` is unchanged: the X.509 still carries the
  baseline key (the «shape is ours» DER walk stays valid); the GOST key
  arrives authenticated inside the bind proof — no new X.509 extensions.
- Cross-family sessions are **never built**: a PqV1-only deployment
  refuses Gost2012 peers and vice versa (enclave policy, §11.1's
  non-interop rule). ID spaces are disjoint; admission checks family
  everywhere it checks identity.

**Stated plainly:** for a Gost2012 node, the *name* is pure GOST
(ID ← 34.10 key ← proof signature), but the *channel confidentiality*
is the PQ baseline. A deployment that needs GOST confidentiality needs
the RFC 9367 transport — a different road, out of scope here.

## 5. Discovery, dsrv, gossip, IPC (Section 4)

**Announce v3** (the one structural wire change): `pubkey:
CompositePublicKey` becomes family-tagged bytes —

```
[crypto_id cite, cert_hash cite, pubkey_family u8, pubkey bytes,
 addresses, relays, roles, signed_at, ttl, sig]
```

- Binding check: `family.bind_check(pubkey_bytes, crypto_id)` — PqV1
  re-derives SHA-256 over ed+mldsa, Gost2012 re-derives Streebog-256
  over the 64-byte key. Unknown family → named refusal (§3.0 law).
- Legacy decode: absence of the family field ⇒ `PqV1`. Every shipped
  record is PqV1 by construction, so the default is total; no version
  byte — absence is the marker.
- The announce signature rides the same SignatureList; a Gost2012 node
  signs with its single `0x0709` entry, and `signing_preimage` covers
  the family field like any other.

**dsrv** inherits the check (verify-before-store calls the same binding
law); AdmissionGate over 34-byte IDs unchanged. **PX/DHT/cache** records
are already HashCite-based and family-blind; wherever code compared
«signature = {Ed25519, ML-DSA}» it compares «signature =
required_entries(family)». **gossip** events: same SignatureList
principle. **IPC**: no new fields.

## 6. Upper layers, storage, migration (Section 5)

- **meshveil** stays a PqV1 deployment (document members name pds keys,
  which are baseline). `wire_id_34` unchanged (both current families are
  34 bytes). A GOST member in a mesh document is a separate future
  design; the `composite_id: Option<HashCite>` slot already has room.
- **pds** is untouched in its core: `KeyId` is an opaque `TaggedDigest`
  (decision 18 — compare, never compute), the log is family-blind.
  `pds-net`'s Link keeps building PqV1 keys internally; its interface
  does not change.
- **seedfile**: GOST keys get a second format, magic `"gost1"` — a
  32-byte 34.10 seed plus the precomputed ID for eyeball checks. Not a
  universal container: there is no second secret *shape* yet; the
  second family will justify generalizing if it needs one.
- **no_std**: the agility mechanism (profile table, `CryptoId`,
  tabulated doors) lives in core `connectome-crypto` and stays
  no_std-clean; the GOST primitives stay behind `gost` (never in
  default builds, MCU builds strip it — as §11.1 already rules).
- **Successor records** (§3.5): one line here — a node changing family
  is a successor record old-ID → new-ID, when that mechanism lands.

## 7. Testing and pins (Section 6)

1. **cryptoid** (proptest over random keys): roundtrip
   `CryptoId → hex → CryptoId` per family; cross-family disjointness
   (same key bytes «in the wrong family» produce different IDs — the
   domain separator works); hex doors accept exactly table-listed
   lengths; unknown cite → `UnknownAlgorithm`.
2. **hashcite**: the GOST table row encodes 36 B / decodes with family;
   the SHA-512 row proves the 66-byte path end-to-end (encode, decode,
   consume == len).
3. **session/bind** (feature `gost`): Gost2012 prove→accept; mutation
   pins — removing the family dispatch, the bind_check, or the
   required-entries check each must fail its test; enclave isolation —
   PqV1-only node refuses Gost2012 peers and vice versa (named).
4. **discovery/dsrv**: Gost2012 announce admitted, binding converges;
   family/key mismatch refused; legacy record (no family field)
   decodes as PqV1.

Mutation pins per workspace convention: every security-relevant test
must be proven able to fail when its guard is removed.

**Gates:** default-feature `cargo test --workspace` stays green without
`gost`; `--features gost` is an additional gate (like the leaf no_std
checks), clippy on both.

## 8. Landing order (Section 7)

1. **Tabulation** — profile table as data, `encoded_len()`, `CryptoId`
   enum (PqV1-only), all hardcoded 34/68/55 (cryptoid.rs, bind.rs,
   cert.rs, announce.rs, e2e.rs, ipc.rs, connectomectl.rs, dsrv
   conformance, registry.rs) → table values, generic `from_hex`.
   Behavior-neutral; existing tests pin no regressions.
2. **Signature policy** — `required_entries(family)` replaces the
   hardcoded {−19, −49} (returns the constant while one family exists).
3. **GOST keys** (feature `gost`) — key type, `"gost1"` seedfile,
   34.10-2012 signatures. *Named risk:* the pure-Rust 34.10-2012 crate
   landscape is thin (`kuznyechik`/`streebog` are maintained; a
   maintained signature crate must be picked at planning time —
   candidates surveyed then, worst case an in-house implementation of
   the RFC 7091 curves with GOSTR3410-2012 parameter set A).
4. **`CryptoId::Gost2012`** — Streebog domain, bind proof with `0x0709`,
   verifier dispatch by family.
5. **Announce v3** — family+bytes+legacy-default; dsrv/DHT/PX through
   `bind_check`.
6. **Doors** — IPC/CLI generic parsing, door tests.

Steps 1–2 land with default features only; 3–6 ride `gost`.

## 9. Out of scope

RFC 9367 TLS transport (GOST confidentiality); cross-family sessions
and translation; meshveil GOST members; a universal seedfile container;
successor-record mechanics; SHA-512 as an ID family.
