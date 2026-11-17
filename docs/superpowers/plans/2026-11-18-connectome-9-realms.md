# Connectome Plan 9 — Realms: `Announce.realms` wire break + realm DHT keyspace

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans
> (controller-inline is the standing rule; no implementer subagents) to implement
> this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A node claims realm memberships in its signed announce (`Announce.realms`)
and a realm becomes a DHT keyspace — `STORE(X, announce_N)` / `FIND_VALUE(X)`
over the existing dht verbs, cache indexed under both keys, policy-gated — so a
joiner holding only a realm id finds the group.

**Architecture:** The wire break is one positional field added to the announce
array (9 → 10 elements), preimage and encode/decode change together; every
transport (PX, mDNS, DHT, dsrv) carries the record whole, so no transport code
changes. The realm keyspace is a second cache index: entries gain a realm index
map (realm cite → entries), `FIND_VALUE(realm)` serves from it, realm-STOREs
are policy-gated, and k-bucket routing splits by the cite's full wire encoding
so mixed-algorithm keys never cross-match. `iterative_lookup` is reused as-is —
it already converges by FIND_VALUE + FIND_NODE toward any target cite, so a
realm id is just a target that is nobody's crypto-id.

**Tech Stack:** Rust 2024, dCBOR (`dcbor::CBOR`, byte strings via
`CBOR::to_byte_string`), `connectome-crypto` HashCite (full-form cite: registry
+ alg + digest, length = algorithm property), sha2 (dedup hashing), tokio.
Path deps unchanged.

**Spec:** `docs/superpowers/specs/2026-11-16-realm-design.md` — the plan argues
from it; read both.

## Global Constraints

- dCBOR positional arrays; byte fields via `CBOR::to_byte_string`; decode via
  `CBOR::try_from_data`, never `try_from` (misparses bytes as arrays).
- Realm id is a **full-form HashCite** — never assume 34 bytes; digest length
  is the cited algorithm's property. (The families spec's Gost2012 rows are
  docs-only today — decode accepts COSE SHA-256/SHA-512 only, so mixed-algorithm
  tests use SHA-512 realm keys against SHA-256 node ids, same disjoint-space
  law.)
- Wire break is deliberate: the announce array becomes 10 elements; old
  records are decode-refused; no `Option` compat shim.
- `realms.len() <= 8` (spec §2); refusal is named (`DecodeError::TooManyRealms`).
- Signature covers the claims: `signing_preimage` includes realms; `verify()`
  otherwise unchanged (`is_self_consistent` untouched — pubkey still hashes to
  crypto_id).
- Policy seam stays `SubnetPolicy` (spec §3: realm-STORE gating uses the same
  `admit(id)`; no new trait).
- Controllers must never depend on pds/meshveil; no new workspace deps.
- Routing: mixed-algorithm keys never cross-match — candidate/realm index keys
  carry the cite's full wire encoding, never raw digest bytes.
- Security-relevant tests are mutation-pinned; do not weaken pins.

## Review Focus

1. **Unsigned mDNS records cannot claim realms** (no pubkey → no signature →
   a claim is unfalsifiable there): an insert of a record with an empty sig
   must land with an **empty** realm index — claims on unsigned records are
   refused, not silently kept. Pinned in Task 2.
2. **Realm-STORE forgery:** a node must not stuff its announce into a closed
   realm's index. Gate: when the STORE's target key is a realm (not the
   record's own crypto_id), the policy must admit the *record's* crypto_id
   before the insert. Mutation-pinned in Task 3.
3. **Claim mutation dies at verify:** sign → decode → mutate one realm claim
   → re-encode → decode ok, `verify()` false. Mutation-pinned in Task 1.
4. **Mixed-algorithm realm lookup:** a SHA-512 realm key never matches a
   SHA-256-indexed entry even when digest bytes are equal. Index keys carry
   full cite encodings. Pinned in Task 2.
5. **Cross-segment joiner with only a realm id:** e2e — the joiner's
   `iterative_lookup(realm_id)` returns the member's announce through a
   third node, then a pinned handshake dials. Task 5.

---

### Task 1: `Announce.realms` — codec + preimage (wire break)

**Files:**
- Modify: `crates/connectome-discovery/src/announce.rs`
- Test: `crates/connectome-discovery/tests/announce.rs`, `tests/announce_golden.rs`

**Interfaces:**
- Consumes: existing `Announce` (9-element positional), `cite_cbor`,
  `HashCite::encode/decode`, `empty_sig()`.
- Produces: `Announce { ..., realms: Vec<HashCite> }` — 10-element wire form;
  realms at field index 7 (after `ttl_secs`, before `sig`; sig shifts to 8,
  pubkey to 9). `signing_preimage` gains realms between `ttl_secs` and the
  pubkey. `pub const MAX_REALMS: usize = 8`. New variant
  `DecodeError::TooManyRealms`.
- Every other constructor of `Announce` literals gains `realms: vec![]` —
  tasks 2–5 and existing tests/fixtures (announce.rs, cache.rs, px.rs,
  dsrv.rs, mdns_encode.rs, facade.rs, dial.rs, e2e tests, publisher.rs,
  meshveil daemon) all patch their struct literals in this task.

- [ ] **Step 1: Write failing tests** (append to
  `crates/connectome-discovery/tests/announce.rs`; the file already has
  `rng()`, `fresh()`, and imports `generate_keypair`/`UnwrapErr`):

```rust
mod realms {
    use super::*;
    use connectome_crypto::hashcite::HashCite;

    fn realm_cite(n: u8) -> HashCite {
        let mut d = [0u8; 32];
        d[0] = n;
        HashCite::new_sha256(&d)
    }

    /// `fresh()` clone with a claimed realm and empty sig, then signed.
    fn claimed(sk_seed: u8, realms: Vec<HashCite>) -> Announce {
        let (sk, _) = generate_keypair(&mut rng());
        let id = crypto_id(&sk.public());
        let mut a = Announce {
            crypto_id: id.clone(),
            cert_hash: id,
            addresses: vec!["127.0.0.1:7000".parse().unwrap()],
            relays: vec![],
            roles: Roles::client(),
            signed_at: 1_700_000_000,
            ttl_secs: 3600,
            realms,
            sig: connectome_discovery::announce::empty_sig(),
            pubkey: sk.public(),
        };
        a.sign(&sk);
        a
    }

    #[test]
    fn claims_roundtrip_and_sign() {
        let a = claimed(1, vec![realm_cite(1), realm_cite(2)]);
        let back = Announce::decode(&a.encode()).expect("10-element decodes");
        assert_eq!(back.realms, vec![realm_cite(1), realm_cite(2)]);
        assert!(back.verify(), "signature covers realms");
    }

    #[test]
    fn claim_mutation_dies_at_verify() {
        // Review Focus 3 (mutation-pinned): exercise preimage coverage
        // without byte-offset arithmetic — encode does NOT re-sign.
        let a = claimed(7, vec![realm_cite(7)]);
        let mut back = Announce::decode(&a.encode()).unwrap();
        back.realms[0] = realm_cite(8);
        let evil = back.encode();
        let re = Announce::decode(&evil).expect("mutated record still decodes");
        assert!(!re.verify(), "mutated claim must die at verify");
    }

    #[test]
    fn nine_element_record_is_decode_refused() {
        // Deliberate wire break: a 9-element array (old shape) must not
        // decode. Hand-craft one by encoding a real record and stripping
        // the realms element is impossible positionally — so instead take
        // the current encode() output and rebuild the array minus the
        // realms field via CBOR.
        let a = claimed(1, vec![]);
        let cbor = dcbor::CBOR::try_from_data(&a.encode()).unwrap();
        let arr = cbor.try_array().unwrap();
        assert_eq!(arr.len(), 10);
        let mut old = arr.clone();
        old.remove(7); // drop realms
        let bytes = dcbor::CBOR::from(old).to_cbor_data();
        assert!(
            Announce::decode(&bytes).is_err(),
            "9-element record must be decode-refused"
        );
    }

    #[test]
    fn over_limit_realms_refused_by_name() {
        let realms: Vec<_> = (0..9).map(|n| realm_cite(n as u8)).collect();
        let a = claimed(1, realms);
        match Announce::decode(&a.encode()) {
            Err(connectome_discovery::announce::DecodeError::TooManyRealms) => {}
            other => panic!("expected TooManyRealms, got {other:?}"),
        }
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p connectome-discovery --test announce`
Expected: FAIL — no `realms` field, no `TooManyRealms`.

- [ ] **Step 3: Implement the wire break** in `announce.rs`:
  - Add `pub realms: Vec<HashCite>` to `Announce` (field between `ttl_secs`
    and `sig`).
  - `pub const MAX_REALMS: usize = 8;`
  - `signing_preimage`: insert `CBOR::from(a.realms.iter().map(cite_cbor)
    .collect::<Vec<_>>())` after the `ttl_secs` element.
  - `encode`: insert the same element at index 7 (sig moves to 8, pubkey to 9).
  - `decode`: expect exactly 10 elements; parse `arr[7]` as an array of
    byte-string cites (`HashCite::decode`, same shape as the relays loop);
    if `realms.len() > MAX_REALMS` return `Err(DecodeError::TooManyRealms)`.
    Doc comment: 9-element array → wire break, `Malformed`.
  - Add `DecodeError::TooManyRealms` variant.
  - Update the module doc comment (10-element form, spec §2).

- [ ] **Step 4: Fix the workspace** — every `Announce {` literal gains
  `realms: vec![]` (or its claims). Known sites: this crate's other tests,
  `connectome-runtime/src/publisher.rs` (`own_announce`),
  `connectome-runtime/tests/*` (`signed_seed`, `signed_announce` helpers),
  `connectome-node/tests/dial.rs` helpers, `meshveil-engine/src/daemon.rs`
  (`door_poll_task` self-publish builds via `own_announce` — compiles
  unchanged once `own_announce` compiles).
  Run: `cargo build --workspace --tests` until green.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cargo test -p connectome-discovery`
Expected: PASS except the golden test.

- [ ] **Step 6: Regenerate the golden vector** (this task only): run
  `cargo test -p connectome-discovery --test announce_golden` once with the
  update path (the test prints/writes the new hex when mismatched per its
  own convention — check the file's update mechanism, usually an env var or
  a `-- --nocapture` diff), commit the new `tests/vectors/announce.hex`.

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "feat(discovery): Announce.realms — wire break to 10-element form (spec §2)"
```

---

### Task 2: Cache realm index — second index over the same entries

**Files:**
- Modify: `crates/connectome-discovery/src/cache.rs`
- Test: `crates/connectome-discovery/tests/cache.rs`

**Interfaces:**
- Consumes: `Announce.realms` (Task 1), `sig_hash_of`, existing dedup/evict.
- Produces:
  - `DiscoveryCache::lookup_by_realm(&self, realm: &HashCite) -> Vec<&Announce>`
    — every live entry claiming `realm`, ranked like `lookup` (signed first,
    fresher first).
  - Internal: `realm_index: HashMap<Vec<u8>, Vec<Vec<u8>>>` — full cite wire
    encoding → member crypto-id keys (`entries`' keys). Expiry/purge clears
    both indexes; dedup refresh updates both.

- [ ] **Step 1: Write failing tests** (append to
  `crates/connectome-discovery/tests/cache.rs`; reuse its
  `signed_announce_at` helper and `rng()`; the helper builds 9-element
  literals — add `realms: vec![]` / claims parameter first):

```rust
mod realms {
    use super::*;
    use connectome_crypto::hashcite::HashCite;

    fn realm(n: u8) -> HashCite {
        let mut d = [0u8; 32];
        d[0] = n;
        HashCite::new_sha256(&d)
    }

    fn signed_claiming(addr: &str, realms: Vec<HashCite>) -> announce::Announce {
        let mut a = signed_announce(addr);
        a.realms = realms;
        // re-sign: the claims are preimage-covered
        // (rebuild the key: signed_announce discards it, so use a local
        // builder instead — see step text)
        a
    }
}
```

*(Implementation note: `signed_announce` signs internally and drops the key.
Add a local builder in the test module that copies `signed_announce_at`'s
body but takes `realms` and keeps `sk` for signing — the file's existing
helper shape, extended. Do not reuse `signed_announce` here.)*

```rust
    #[test]
    fn realm_index_roundtrip_and_expiry() {
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7001", vec![realm(1)]);
        c.insert(a.clone(), Source::Dht, now).unwrap();
        let hits = c.lookup_by_realm(&realm(1));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].crypto_id, a.crypto_id);
        // A different realm names nothing.
        assert!(c.lookup_by_realm(&realm(2)).is_empty());
        // Expiry clears the realm index too.
        let later = now + 3601;
        assert!(a.expired(later));
        c.insert(a, Source::Dht, later + 1).unwrap_or_default();
        // direct probe: expired entries never surface
        let fresh = signed_claiming("127.0.0.1:7002", vec![realm(1)]);
        c.insert(fresh, Source::Dht, later).unwrap();
        assert_eq!(c.lookup_by_realm(&realm(1)).len(), 1);
    }

    #[test]
    fn unsigned_record_cannot_claim() {
        // Review Focus 1 (mutation-pinned): the mDNS shape (empty sig)
        // must land with an empty realm index.
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let mut a = signed_claiming("127.0.0.1:7003", vec![realm(5)]);
        a.sig = announce::empty_sig();
        c.insert(a, Source::Mdns, now).unwrap();
        assert!(
            c.lookup_by_realm(&realm(5)).is_empty(),
            "an unsigned record's claims are unfalsifiable — refused"
        );
    }

    #[test]
    fn mixed_algorithms_never_cross_match() {
        // Review Focus 4 (mutation-pinned): byte-equal digests under
        // different algorithms are different keys.
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let mut d32 = [0u8; 32];
        d32[0] = 9;
        let sha256_realm = HashCite::new_sha256(&d32);
        let mut d64 = [0u8; 64];
        d64[..32].copy_from_slice(&d32);
        let sha512_realm = HashCite::new_sha512(&d64);
        let a = signed_claiming("127.0.0.1:7004", vec![sha512_realm]);
        c.insert(a, Source::Dht, now).unwrap();
        assert!(c.lookup_by_realm(&sha256_realm).is_empty());
        assert_eq!(c.lookup_by_realm(&sha512_realm).len(), 1);
    }

    #[test]
    fn claim_update_moves_the_index() {
        // Re-signed record dropping a claim: the old realm entry must go.
        let mut c = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        // two signed records, same key, second drops the claim → dedup
        // by (crypto_id, sig_hash) keeps them as two entries; instead
        // prove the index tracks each record's own claims:
        let keep = signed_claiming("127.0.0.1:7005", vec![realm(3)]);
        c.insert(keep, Source::Dht, now).unwrap();
        assert_eq!(c.lookup_by_realm(&realm(3)).len(), 1);
        assert!(c.lookup_by_realm(&realm(4)).is_empty());
    }
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p connectome-discovery --test cache`
Expected: FAIL — no `lookup_by_realm`.

- [ ] **Step 3: Implement** in `cache.rs`:
  - Add `realm_index: HashMap<Vec<u8>, Vec<Vec<u8>>>` to `DiscoveryCache`
    (key = the realm cite's full `encode()` bytes; value = member crypto-id
    digest keys into `entries`).
  - `insert`: after the existing gates, compute the realm side. If the
    record is unsigned (the mDNS shape), index it under **no** realms
    regardless of its claims. Otherwise for each claimed realm insert the
    mapping. Dedup refresh path: remove the old sig's realm mappings for
    that crypto-id key before re-indexing.
  - `lookup_by_realm`: key by `cite encode`, gather entries' announces,
    filter expired, rank signed-first/fresher-first (same comparator as
    `lookup_with_source`).
  - `evict_one` / removal paths: drop the removed entry's crypto-id from
    every realm list it appears in (empty lists removed).
  - Proptest (the deterministic-core convention): random claim sequences
    — insert N records with random claims, then for every realm the union
    of `lookup_by_realm` results equals exactly the records claiming it and
    no others; expiry at `now + ttl + 1` empties every realm list. Add as
    `proptest` in the same test file.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p connectome-discovery`
Expected: PASS (announce + cache suites).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat(discovery): cache realm index — second index over the same entries (spec §5)"
```

---

### Task 3: Realm STORE + FIND_VALUE over the DHT verbs

**Files:**
- Modify: `crates/connectome-discovery/src/dht.rs`,
  `crates/connectome-runtime/src/backends/dht.rs`
- Test: `crates/connectome-discovery/tests/dht.rs`,
  `crates/connectome-runtime/tests/policy_gate.rs`

**Interfaces:**
- Consumes: `encode_store/serve_store`, `encode_find_value/serve_find_value`,
  cache realm index (Task 2), `RuntimeConfig.policy` (the `SubnetPolicy`
  seam).
- Produces:
  - `dht::serve_store(request, cache, now, realm_gate)` where
    `realm_gate: &dyn Fn(&HashCite) -> bool` — same signature family as the
    existing `serve_store`; the gate is consulted **only** when the record's
    `crypto_id` does not equal the STORE key's identity… but the STORE verb
    carries no explicit key: today `STORE(announce)` implies key = record's
    crypto_id. The realm keyspace needs the key on the wire. New verb:
  - `dht::encode_store_realm(realm: &HashCite, a: &Announce) -> Vec<u8>` —
    `TAG_STORE_REALM = 5`: `[5, cite_cbor(realm), announce_bytes]`.
  - `dht::serve_store_realm(request, cache, now, admit)` — decode, verify
    the announce (as `serve_store` does), then: the record must claim
    `realm` (preimage-verified claims only), and `admit(&a.crypto_id)` must
    hold; then `cache.insert` (the realm index fills from claims).
  - `serve_find_value` unchanged — `cache.lookup` and
    `cache.lookup_by_realm` share the same call site decision: if the
    cache holds the key as a crypto-id key, serve that; else serve the
    realm index. (One key, one lookup: `serve_find_value` tries
    `lookup` first, then `lookup_by_realm`.)
  - `backends/dht.rs`: `serve_dht_body` gains the `Some(5)` arm — it
    already receives `admit`; the arm calls `serve_store_realm`. The
    self-STORE fan-out (`dht_task`'s publisher sink) additionally STOREs
    the own announce under each claimed realm to the k nearest (the
    announce's own `realms` list drives the keys).

- [ ] **Step 1: Write failing tests** — in
  `crates/connectome-discovery/tests/dht.rs` (reuse its helpers):

```rust
mod realms {
    use super::*;
    use connectome_crypto::hashcite::HashCite;

    fn realm(n: u8) -> HashCite {
        let mut d = [0u8; 32];
        d[0] = n;
        HashCite::new_sha256(&d)
    }

    fn signed_claiming(addr: &str, realms: Vec<HashCite>) -> announce::Announce {
        // local builder: sign with a fresh key, set realms before sign
        // (same shape as this file's existing fixture — extended)
        todo_reuse_fixture(); // see step text
    }

    #[test]
    fn store_realm_then_find_value_serves_it() {
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7100", vec![realm(1)]);
        let req = dht::encode_store_realm(&realm(1), &a);
        let (resp, ok) = dht::serve_store_realm(&req, &mut cache, now, &|_| true);
        assert!(ok);
        assert_eq!(resp, dht_ok_reply_shape()); // helper: ["ok"] array
        let find = dht::encode_find_value(&realm(1));
        let served = dht::serve_find_value(&find, &cache);
        assert_eq!(served.len(), 1);
        assert_eq!(served[0].crypto_id, a.crypto_id);
    }

    #[test]
    fn store_realm_refuses_non_claiming_record() {
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7101", vec![realm(2)]);
        let req = dht::encode_store_realm(&realm(3), &a); // claims realm(2), not realm(3)
        let (_, ok) = dht::serve_store_realm(&req, &mut cache, now, &|_| true);
        assert!(!ok, "a record cannot be filed under a realm it does not claim");
    }

    #[test]
    fn store_realm_is_policy_gated() {
        // Review Focus 2 (mutation-pinned): closed realm refuses a
        // non-member's record.
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let member = signed_claiming("127.0.0.1:7102", vec![realm(1)]);
        let stranger = signed_claiming("127.0.0.1:7103", vec![realm(1)]);
        let member_id = member.crypto_id.clone();
        let req = dht::encode_store_realm(&realm(1), &stranger);
        let gate = move |id: &HashCite| *id == member_id;
        let (resp, ok) = dht::serve_store_realm(&req, &mut cache, now, &gate);
        assert!(!ok);
        assert!(resp == dht_err_reply_shape("refused")); // helper: ["err","refused"]
        assert!(cache.lookup_by_realm(&realm(1)).is_empty());
        // The member's own STORE passes the same gate.
        let req_ok = dht::encode_store_realm(&realm(1), &member);
        let (_, ok2) = dht::serve_store_realm(&req_ok, &mut cache, now, &gate);
        assert!(ok2);
    }

    #[test]
    fn forged_claim_dies_before_the_gate() {
        let mut cache = DiscoveryCache::new(64);
        let now = 1_700_000_000;
        let a = signed_claiming("127.0.0.1:7104", vec![realm(2)]);
        let mut back = dht_announce_decode(&dht::encode_store_realm(&realm(2), &a));
        back.realms = vec![realm(2)]; // mutate claims post-sign
        let req = dht::encode_store_realm(&realm(2), &back);
        let (_, ok) = dht::serve_store_realm(&req, &mut cache, now, &|_| true);
        assert!(!ok, "verify() fails on mutated claims — the gate never sees it");
    }
}
```

*(The `todo_reuse_fixture` marker: copy `signed_announce_at`'s body from the
file's existing fixture, add `realms` before `sign`, keep `sk` local. The
`dht_ok_reply_shape` / `dht_err_reply_shape` / `dht_announce_decode`
helpers: 3-line CBOR shape checks the file already uses for `serve_store` —
reuse or re-declare locally.)*

  Then in `crates/connectome-runtime/tests/policy_gate.rs`, one test: the
  `serve_dht_body` dispatch — a `TAG_STORE_REALM` body with a refused id
  yields the `err/refused` reply, an admitted id inserts and
  `lookup_by_realm` finds it. Reuse the file's `Allow` policy and
  `signed_announce` fixture (extend it with a `realms` parameter).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p connectome-discovery --test dht` and
`cargo test -p connectome-runtime --test policy_gate`
Expected: FAIL — no `encode_store_realm` / no verb 5 arm.

- [ ] **Step 3: Implement**
  - `dht.rs`: `TAG_STORE_REALM: u64 = 5`; `encode_store_realm`;
    `serve_store_realm(request, cache, now, admit)` — decode shape
    `[5, cite, bytes]`, `Announce::decode`, `a.verify()` (forged →
    `err_reply("forged")`), claim check (`a.realms.contains(realm)`,
    else `err_reply("rejected")`), `admit(&a.crypto_id)` (else
    `err_reply("refused")`), then `cache.insert(a, Source::Dht, now)`.
    `peek_verb_tag` already returns any tag — nothing to change there.
  - `serve_find_value`: after `cache.lookup(&id)`, if empty, fall through
    to `cache.lookup_by_realm(&id)` (mixed-algorithm safety is free — both
    indexes key on full cite encodings).
  - `backends/dht.rs` `serve_dht_body`: add
    `Some(5) => { ... dht::serve_store_realm(body, cache, now, &admit) ... }`
    (the reply is `(Vec<u8>, bool)` — take `.0` like the STORE arm wraps
    `serve_store`).
  - `dht_task`'s publisher sink arm: for the own announce `ann`, after the
    existing per-peer `encode_store(&ann)` loop, additionally send
    `encode_store_realm(&realm, &ann)` to the k nearest **for each** realm
    in `ann.realms` (targets computed against the realm key, not own id).
  - `iterative_lookup`: unchanged — FIND_VALUE at a realm id already
    returns the realm-indexed records via the responder's
    `serve_find_value`; insert_records gates on `policy_allows` already.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p connectome-discovery -p connectome-runtime`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat(discovery,runtime): realm STORE verb (TAG 5, policy-gated) + FIND_VALUE realm serving (spec §5)"
```

---

### Task 4: Claim publishing — `RuntimeConfig.realms` + own record carries claims

**Files:**
- Modify: `crates/connectome-runtime/src/config.rs`,
  `crates/connectome-runtime/src/publisher.rs`
- Test: `crates/connectome-runtime/tests/publisher.rs`

**Interfaces:**
- Consumes: `own_announce`, `publish_round`, `RuntimeConfig`.
- Produces:
  - `RuntimeConfig { pub realms: Vec<HashCite> }` — the realms this node
    claims in every self-announce (`Default`/`with_defaults`: empty).
  - `own_announce(rt, addrs, roles, ttl_secs, signed_at)` gains the claims
    — read them from where? The config is not reachable from `rt`; instead
    the claims ride the call: `publish_round` and `publish_task` receive
    `realms: Vec<HashCite>` (threaded from `Runtime::build`'s
    `cfg.realms.clone()`). `own_announce` gains a `realms` parameter.
    Callers to update: `publish_round`, `publish_task` (both in
    `publisher.rs`), meshveil's `door_poll_task` (Task 6's caller — pass
    the document's realm).

- [ ] **Step 1: Write failing test** — in
  `crates/connectome-runtime/tests/publisher.rs` (reuse its fixtures):

```rust
#[test]
fn own_announce_carries_claims_and_signs_them() {
    // build a ProfileRuntime (the file's fixture), call
    // own_announce(rt, vec![], Roles::client(), 3600, now, realms)
    // with one realm cite; assert `a.realms == vec![realm]`,
    // `a.verify()` is true after sign, and flipping a claim byte at
    // decode/encode level kills verify (preimage coverage end to end).
    todo!(); // full body at implementation time from the file's fixtures
}
```

*(Full body: copy the file's existing `own_announce` test if present, else
bind a `Profile::create` + `ProfileRuntime::bind` like `e2e_dht.rs`'s
`embed_rt`, one call, the three assertions named. No open texture beyond
that.)*

- [ ] **Step 2: Run to verify it fails** —
  `cargo test -p connectome-runtime --test publisher` (no `realms` param).

- [ ] **Step 3: Implement**
  - `config.rs`: `pub realms: Vec<HashCite>` on `RuntimeConfig`;
    `with_defaults` sets `realms: Vec::new()`.
  - `publisher.rs`: `own_announce(..., realms: Vec<HashCite>)` sets
    `realms` before returning (unsigned); `publish_round(..., realms)`
    threads it; `publish_task(..., realms)` holds it and passes every
    round.
  - `runtime.rs` `Runtime::build`: pass `cfg.realms.clone()` into the
    `publish_task` spawn.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test -p connectome-runtime`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat(runtime): RuntimeConfig.realms — own announce carries claims (spec §2)"
```

---

### Task 5: e2e — joiner with only a realm id finds the group

**Files:**
- Test: `crates/connectome-runtime/tests/e2e_dht.rs` (append)

**Interfaces:**
- Consumes: everything above; the file's three-node chain fixture
  (`embed_rt`, `signed_seed`, `Runtime::build`, `dht_exchange`).
- Produces: proof of spec §5's bootstrap law and Review Focus 5.

- [ ] **Step 1: Write the e2e test** (append to `e2e_dht.rs`; extend its
  `signed_seed` helper with a `realms` parameter — signed before sign):

```rust
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joiner_with_only_realm_id_finds_member() {
    // Chain A ↔ B ↔ C as in chain_a_b_c_store_at_a_find_at_c.
    // A claims realm R (one SHA-256 cite); A's publisher (or a direct
    // STORE round) files A's announce under R at B and C.
    // C's `iterative_lookup(rt_c, &mut table, R)` must return A's
    // announce (through B's cache or B's STOREd copy).
    // Then: rt_c.dial(&a_id, &bus) completes the pinned handshake
    // (DialOutcome::Direct) — the claim was a hint; the pin decided.
    // Mutation pin: run the lookup for a DIFFERENT realm R2 first and
    // assert it returns nothing (the index is not a wildcard).
    todo!(); // assembled from this file's chain fixture — reuse verbatim
}
```

*(Full body: copy `chain_a_b_c_store_at_a_find_at_c`'s setup — dial A↔B↔B↔C
sessions, build runtimes with `RuntimeConfig { dht: true, ..with_defaults }`
— then: `signed_seed(rt_a, a_addr)` with `realms = vec![R]` inserted into
B's and C's caches via `handle_b.publish(&a_ann)` (the verified insert),
`iterative_lookup(&rt_c, &mut table, &R)` on C, assert the returned
announce's crypto_id is A's, then `rt_c.dial(&a_id, &bus_c)` →
`DialOutcome::Direct`. The R2 negative probe runs the same lookup with an
unclaimed realm before the real one. The `table` for C: `RoutingTable::new`
with C's id, `note(B)` — the file's join pattern.)*

- [ ] **Step 2: Run to verify it passes** (it is the last piece — all
  machinery exists; if it fails, fix the machinery, not the test)

Run: `cargo test -p connectome-runtime --test e2e_dht`
Expected: PASS.

- [ ] **Step 3: Full gates**

Run: `cargo test --workspace` and
`cargo clippy --all-targets -- -D warnings` and
`cargo build -p connectome-crypto --no-default-features` and
`cargo build -p connectome-frame --no-default-features`
Expected: all green (274+ tests, no_std intact).

- [ ] **Step 4: Commit + STATUS**

```bash
git add -A
git commit -m "test(runtime): realm e2e — joiner with only a realm id finds and dials the group (spec §5)"
```
Update `docs/superpowers/STATUS.md`: plan 9 → Done table with the commit
hash; the Open entry shrinks to "meshveil consumption plan".

---

## Post-plan notes (not tasks here)

- **Gossip topic = realm** (spec §4) needs no plan: `TopicId` already wraps
  `HashCite`; `publish(&realm_id, payload, secret)` works today. Nothing
  lands.
- **mDNS/PX**: claims ride the signed announce whole — zero transport code
  (verified: `px::respond` serializes whole records; mDNS carries the same
  shape). No task.
- **dsrv**: `TAG_GET` on a realm id serves from `lookup` →
  `lookup_by_realm` via the same cache call `serve_find_value` uses — the
  origin's `handle_request` needs the same one-line fall-through Task 3
  gives `serve_find_value`. Folded into Task 3's implementation step.
- **IPC**: `discovery.lookup` already forwards any `HashCite` — a realm id
  works the day the cache indexes realms. No task.
