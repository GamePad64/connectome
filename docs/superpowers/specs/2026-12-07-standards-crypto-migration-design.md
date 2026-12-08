# Standards crypto migration: RFC 10073 identity end-to-end

- Date: 2026-12-07
- Status: design (implementation plan to follow)
- Supersedes: the internal composite format for identity crypto
  (seedfile `CTMSEED1`, Ed-SPKI + private-extension certificates,
  ad-hoc composite signature, 68-hex crypto-ID).

## Goal

Replace connectome's self-invented identity crypto with standard,
IANA-cited constructions so that **swapping ciphers later changes
defaults and registry rows, not file formats or wire formats**.
Everything below cites existing registries; the project assigns no
OIDs, codepoints, or tag values (algorithm-neutrality principle).

Approved by owner 2026-12-07 (chat): standard composite certificate,
PKCS#8 seed file, RFC 10073 signatures, dCBOR cite crypto-ID. No
backward compatibility: old `.seed` files and old handshakes simply
stop working (ecosystem-internal protocol; cut-over, not migration).

## 1. Private key: PKCS#8 OneAsymmetricKey (RFC 5958, RFC 10073 §5.1)

`CompositeSecretKey` serializes as OneAsymmetricKey:

- `algorithm` AlgorithmIdentifier: OID `id-MLDSA65-Ed25519-SHA512`
  = `1.3.6.1.5.5.7.6.48` (RFC 10073 §6), parameters absent.
- `privateKey` OCTET STRING = `SerializePrivateKey` output
  (RFC 10073 §4.2): `mldsaSeed(32) ‖ ed25519_seed(32)` = 64 bytes.
  ML-DSA seed first — RFC-mandated order; our current internal
  order (ed first) is reversed at this boundary only.
- `publicKey` field present (both halves; enables offline
  verification of backups).
- Encrypted form (PBES2) is **out of scope** for v1; the file is
  stored like today's seed file: temp+rename at mode 0600.
- On-disk encoding: PEM `-----BEGIN PRIVATE KEY-----` (std base64
  of DER) so one file is a portable backup / machine-transfer unit.

`seedfile.rs` is rewritten around this: `MAGIC`/72-byte layout is
deleted, no v1 read path. `Protection` audit (Unix0600/WindowsAcl/
BestEffort/Denied) survives unchanged, now wrapping the PKCS#8 file
instead of `.seed`.

Key reuse (RFC 10073 §9.3): the composite key pair is used for
composite signatures only. No component is ever exposed or used as
a standalone Ed25519 or ML-DSA key. This kills any thought of the
Ed25519 half signing TLS CertificateVerify — the certificate below
carries the full composite key and its CertificateVerify is a full
composite signature.

## 2. Certificate: RFC 10073 composite self-signed X.509

The session certificate is a standard self-signed X.509 whose
`SubjectPublicKeyInfo` is the composite key:

- `algorithm` = OID 48 (same as §1), `subjectPublicKey` BIT STRING
  = `mldsaPK(1952) ‖ edPK(32)` = 1984 bytes (RFC 10073 §4.1
  DeserializePublicKey, fixed split by OID).
- `signatureAlgorithm` = OID 48; `signatureValue` BIT STRING =
  RFC 10073 composite signature, 3373 bytes (see §3).
- keyUsage: digitalSignature (RFC 10073 §5.2).

Implementation:

- rcgen is dropped for identity certs (it cannot emit arbitrary
  SPKI OIDs). Certificates are built and parsed with the `der`
  crate (already a dependency): one builder for
  TBSCertificate + SPKI, one walker replacing `find_ed_spki` /
  `find_mldsa_ext` / the PEN-57349 private extension — the private
  OID `MLDSA_EXT_OID` and both hand-rolled DER helpers are deleted.
- Certificate stays self-signed with long validity (current
  behavior); identity and liveness remain separate concerns
  (announce `signed_at` is the liveness signal, unchanged).
- `cert_crypto_id(der)` (see §4) and `embedded_key(der)` keep their
  names and roles; internals change to the composite SPKI walk.

## 3. Signatures: RFC 10073 Sign/Verify

`signature.rs` gains the RFC-conformant composite operation:

```
M' := Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA512(M)
```

- `Prefix` = ASCII `"CompositeAlgorithmSignatures2025"`.
- `Label` = `"COMPSIG-MLDSA65-Ed25519-SHA512"`.
- `PH` = SHA-512 (IANA COSE alg -44; cite, not hardcode — the
  PROFILE table in `hashcite.rs` already carries the row).
- ML-DSA half: `ML-DSA.Sign(mldsaSK, M', ctx = Label)`
  (ml-dsa `sign_deterministic(msg, ctx)` — API confirmed).
- Ed25519 half: `Ed25519.Sign(edSK, M')`.
- `sig = mldsaSig(3309) ‖ edSig(64)`; verify splits at 3309 and
  requires **both halves valid** (matches our existing composite
  rule; a failure in either half fails the whole verify).

Domain separation for connectome uses `ctx` (e.g. the existing
bind domain), not a private prefix — the RFC prefix/label block is
the domain separator. Current `signature.rs::sign` (pure ML-DSA,
empty ctx) is replaced; no caller outside TLS uses the old form
(PDS rights log signs with its own `pds-suite` composition and is
out of scope for this plan, except as noted in §7).

Known-answer tests: RFC 10073 Appendix E vectors for
`id-MLDSA65-Ed25519-SHA512` (downloaded JSON at
`/home/alex/.claude/jobs/f34b00da/tmp/`, to be vendored under
`crates/connectome-crypto/tests/vectors/`): verify `s` / `sWithContext`
over `m`, validate the `x5c` self-signed cert, and re-sign from
`sk_pkcs8` — the last doubles as the PKCS#8 round-trip test.

## 4. Crypto-ID: hash of the composite SPKI, dCBOR cite encoding

Definition change:

```
crypto_id(cert) = HashCite( SHA-256, SHA-256(SPKI_DER) )
```

i.e. hash **the full composite SPKI DER**, not the hand-concatenated
key halves with domain tag. Wire encoding stays the existing
dCBOR cite pair `[COSE-alg, digest]` = `[-16, 32 bytes]`, canonical
byte strings; display form becomes lowercase hex **72 chars**
(was 68). `hashcite.rs` PROFILE gains a SHA-512 row marked
buildable (alg -44, 64 bytes) so switching the profile default is a
table edit, not a format change — the algorithm-neutrality answer
to "what if we swap hashes".

`to_hex` / `from_hex` and every place that pins 68 chars
(`connectome-crypto`, `connectome-session`, `connectome-discovery`
mDNS base32 form, `connectome-node` SNI keys, docs, and CLAUDE.md's
"68 chars" invariant) update to 72. mDNS base32 form recomputes
from the new digest (length-derived, unchanged logic).

## 5. TLS: composite pin stays in the verifier

Chosen design: the TLS certificate **is** the identity (composite
SPKI), and the pin stays where it is today — no bind-proof step,
no app-layer identity check, no pre-auth DoS window.

- `ConnectomeClientCertVerifier` / `ConnectomeServerCertVerifier`
  keep `crypto_id(embedded_key(cert)) == expected` unchanged in
  shape; internals pick up the §4 digest change.
- CertificateVerify: rustls has no IANA SignatureScheme codepoint
  for composite signatures (registry holds only ed25519 0x0807 and
  draft mldsa 0x0904–0x0906), and we must not invent one. The
  custom verifiers therefore do **not** delegate to
  `verify_tls13_signature` for the composite scheme: they extract
  the CertificateVerify signature themselves (3373 bytes) and run
  RFC 10073 Verify over the transcript hash with the cert's
  composite public key, ignoring the `dss.scheme` field value
  beyond format sanity. `supported_verify_schemes()` returns the
  composite marker as `SignatureScheme::Unknown(0x****)` consistent
  with the peer's chosen value — it is never matched for meaning.
  This is the one place where "standard" stops one level down
  (standard cert, standard signature content, non-standard
  scheme signalling); stated plainly per house style.
- `shared_tls.rs` `SharedCertResolver` unchanged except profile
  keys are the new 72-hex ids.
- ALPN, exporter (`connectome-bind-v1` label), and `DIAL_ATTEMPT_DEADLINE`
  are untouched. `bind.rs` mode (ii) is no longer part of session
  establishment; the module is kept only if other callers exist
  (checked at plan time; expected deletion).

Mutation-pinned tests in `verifier.rs` (pin mismatch, wrong-key
hash, structure rejection) migrate to the composite SPKI digest —
same assertions, new internals; none are deleted or weakened.

## 6. CLAUDE.md invariant update

"session handshake pins cert hash to crypto-ID (verifier pin)"
remains true verbatim — this design was chosen precisely to keep
it. The 68-hex invariant becomes 72-hex. CLAUDE.md "Current state"
gains a row for this plan; STATUS.md gets the open-gap entry.
(As-built correction: the wire cite size is unchanged — 34 B /
68 hex / 55 base32 — because the COSE -16 varint is one byte;
only the preimage changed.)

## 6a. Posture note: NSA advisory PP-26-4956 (2026-12-01/02) and profile review triggers

On 2026-12-01/02 NSA issued advisory PP-26-4956 ("Immediate Actions
to Push Toward Post-Quantum") urging NSS operators to accelerate the
CNSA 2.0 transition, citing "harvest now, decrypt later" and
unpublished cryptanalysis claims by frontier AI companies against
the discrete-log problem (~85-bit claimed work for 256-bit curves).
Chrome will stop trusting ECDSA P-256 CA keys on 2027-03-15.

Impact assessment for this design:

- The composite verification law ("both halves, never either") is
  unaffected by the attack class: a break of the discrete log does
  not help against the mandatory ML-DSA half. The hybrid did its job
  — Ed25519 is now the flagged half, ML-DSA-65 is the compensating
  half. The direction of the insurance reversed, the strength did not.
- The `mldsa65` TLS codepoint (0x0905) exists in IANA only via
  draft-ietf-tls-mldsa-06 (`recommended: N`); the composite TLS
  codepoint (draft-ietf-tls-composite-ml-dsa) is still unassigned
  (0x0907–0x0910 "Unassigned" per the live registry, checked
  2026-12-08). No action possible or needed until an RFC lands.
- Deliberate non-change: we keep the composite profile rather than
  switching to pure ML-DSA now. Both doubts point the same way —
  Ed25519 is flagged but the risk is immature, ML-DSA is strong but
  young; the hybrid covers both. Switching identity (wire break,
  new crypto-IDs for every node) on an unpublished claim is not
  justified.

**Profile review triggers** — revisit the PqV1-vs-PqOnly profile
choice when any of these fires:
1. draft-ietf-tls-mldsa (or draft-ietf-tls-composite-ml-dsa)
   becomes an RFC with a permanent IANA codepoint;
2. the claimed ECC cryptanalysis is published and reproduced, or
   further NIST/NSA guidance degrades 256-bit ECC formally;
3. ML-DSA accumulates field years (e.g. by 2029–2030) with no
   credible break, per NIST IR 8547's 2030 deprecation line.

Until then the chosen profile is PqV1 (composite), by design.

## 7. Out of scope (separate plans, noted for coherence)

- PDS `KeyId` (`pds-log::bridge`): hashes the raw key bytes with
  its own TaggedDigest; alignment to the same
  cite+SPKI rule is a pds-side spec. PDS path-deps on
  `connectome-crypto` for transport ids, so the 72-hex change
  touches `pds-net` peers/dial strings — enumerated at plan time.
- `pds-suite` signature composition: independent, unverified
  against RFC 10073; a candidate follow-up to adopt §3's shared
  implementation.
- Encrypted (PBES2) key files, successor records, certificate
  renewal/rotation.

## 8. Test plan

1. **KATs** (RFC 10073 Appendix E, §3 above): sign/verify/cert
   parse/PKCS#8 load, both ctx variants.
2. **Proptest invariants** (deterministic-core rule): PKCS#8
   serialize→deserialize round-trip preserves ids and signatures;
   crypto-ID of a cert equals cite of its SPKI over random key
   pairs; M' construction length invariants.
3. **Mutation pins**: existing verifier pins migrated (§5); new
   pins — PKCS#8 OID must match 48 (tamper → load error), both
   signature halves required (drop either → verify fails), 72-hex
   round-trip (`from_hex(to_hex(id)) == id`, 68-hex input rejected).
4. **Workspace gates**: `cargo test --workspace`,
   `cargo clippy --all-targets -- -D warnings`,
   `cargo build -p connectome-crypto --no-default-features`,
   plus a build of `pds` (path-dep on connectome-crypto) to catch
   72-hex fallout.
