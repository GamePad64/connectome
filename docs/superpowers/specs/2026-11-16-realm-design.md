# Connectome realms — self-claimed groups over discovery + gossip

**Date:** 2026-11-16 (revised 2026-11-17: realm id is a full-form HashCite;
realm IS a DHT keyspace — plan 10 merged into plan 9)
**Status:** Approved design (brainstorm 2026-11-16, revisions 2026-11-17);
plans 9 + meshveil consumption to follow.
**Language:** English; conversation with the owner in Russian.

## 1. What a realm is

A **realm** is an application-named set of nodes — "a multicast group over
the Internet". The realm id is a **free HashCite in full form** —
`(registry, alg, digest)` with the digest length a property of the cited
algorithm (§3.0/§3.1 of the v1 spec; the Gost2012 family cites
Streebog-256 the same way PqV1 cites SHA-256). Connectome only carries the
citation; the application chooses the value (a pds store picks one, a
meshveil document carries one, a family may share one id across several
stores, a public app gives all its instances one id — the bitcoin-like
case). Nothing derives it, nothing registries it. Different hash
algorithms produce **disjoint realm spaces** (the §3.1 law, inherited);
cross-algorithm mixing is a decode-time non-match, never a collision.
Duplicate ids across unrelated networks of the *same* algorithm are
possible and harmless: a joiner may reach strangers, the genesis-pin
handshake cuts them off.

A realm is **not**:

- a routing domain (no tunneling, no address plan — meshveil `prefixes` and
  connectome `SubnetPolicy` stay unrelated as before);
- an authority (membership is whoever the application admits — see §3).

Two consumption classes are named up front so the entity does not fuse with
the meshveil case:

- **Closed group** (meshveil, pds): membership = the application's document
  (rights log / NetConfig), injected through the existing `SubnetPolicy`
  slot (`admit(id) -> bool`).
- **Open group** (bitcoin-like): every instance claims one public realm,
  policy = `OpenPolicy`; trust in *messages* is the publisher's signature,
  trust in *doors* is the handshake pin.

## 2. Claim: `Announce.realms` (wire break)

`Announce` gains `pub realms: Vec<HashCite>` — a **self-claim** ("I serve
these realms"). Rules:

- **Wire break, deliberate.** The field is mandatory (empty vec = no
  realms, encoded as an empty array, field present). `signing_preimage`
  changes; every old announce signature dies. Consumers are two (pds,
  meshveil), both in-tree, both re-signed on next publish; caches heal
  within one TTL. No `Option` field — one break now instead of permanent
  optionality.
- dCBOR byte-string encoding via `CBOR::to_byte_string`, positional
  array rules as everywhere.
- **Limit: at most 8 realms per announce** — an announce stays small and
  the claim list is not a spam vector. Refusal is named
  (`TooManyRealms`).
- The claim proves nothing: any node may claim any realm. The claim is a
  **hint for search**, verified later by use (handshake pin), never by
  admission — a claimed-but-fake record simply never opens a session.
- PX, mDNS, DHT transports carry the announce whole — the claim rides the
  signature, so **zero new code** in transports; only the codec, the
  preimage, and the limit change.

## 3. Membership and policy

Membership is not a connectome structure. The existing `SubnetPolicy`
(`admit(id) -> bool`, tier diagnostics) stays the only admission seam —
meshveil already injects its journal-backed policy, pds will inject its
own, an open app uses `OpenPolicy`. One block, one signature, one author:
the claim says "I am in X", the policy says "X admits you", the handshake
says "you are who you say" — three independent sentences, checked at three
independent doors.

## 4. Naming a topic: realm = gossip group

A realm is addressable as a **gossip topic**: `TopicId` already wraps a
`HashCite`, so publishing into a realm is `publish(&realm_id, payload,
secret)` — signed events, `event_id` dedup (`SeenIds`, default capacity
65536), fanout over QUIC sessions (default 6). Delivery is gossipsub-style
flood: probabilistic coverage, made robust by dedup (retransmits are cheap)
— the bitcoin trade. Named follow-ups, not this design: strict delivery
(ACK/arq layer), epidemic broadcast trees, payload chunking for large
events ("blob RPC" stays spec §12 out-of-scope).

## 5. Lookup: realm IS a DHT keyspace

`FIND_VALUE(HashCite)` and publisher STORE-to-k-nearest already exist
(`discovery/dht.rs`, runtime `backends/dht.rs`) — keyed by the node's own
crypto-id. A realm becomes a **second keyspace over the same machinery**:

- **Same record, second key.** The record stored under a realm id is the
  member's own announce (the self-claim already rides its signature).
  `STORE(X, announce_N)` puts N's announce under realm key X;
  `FIND_VALUE(X)` returns every announce stored there — one lookup finds
  the group at any scale (the bitcoin-like case's requirement, not a
  follow-up).
- **Cache gains a second index.** Today the cache keys entries by
  `crypto_id.digest_bytes()` and `is_self_consistent` demands "the pubkey
  hashes to the crypto_id" — a record *about* someone under a key *not*
  theirs cannot live there. Fix: entries are indexed under both keys —
  the owner's crypto-id (as today) and each claimed realm id (as
  `FIND_VALUE` values). `is_self_consistent` stays: the signature covers
  the whole announce, so a realm-indexed record verifies exactly like a
  self-keyed one.
- **Policy gates the realm STORE.** A STORE under a key the storer does
  not own is refused unless the profile's policy (`SubnetPolicy`
  `admit`, the same seam as §3) admits the record's crypto_id for this
  node — a stranger cannot stuff its announce into a closed realm's
  index. `OpenPolicy` realms accept anyone (the fake-claim case degrades
  per §7).
- **Routing space per hash algorithm.** XOR-distance over digests
  presumes equal-length keys; the §3.1 disjoint-spaces law resolves it:
  k-buckets are keyed by the cite's `(registry, alg)` — realm keys and
  node ids share a routing space only when they cite the same hash
  algorithm. A `FIND_VALUE` under a Gost2012 realm never mixes with
  PqV1 buckets.

mDNS and PX keep working as claim filters (§2's claim rides the announce
whole); the DHT keyspace is what makes cross-segment zero-address
bootstrap **guaranteed** rather than best-effort: a joiner holding only a
realm id runs FIND_NODE/FIND_VALUE toward it and dials what comes back —
the genesis-pin handshake cuts out strangers (degradation per §7).

## 6. meshveil consumption (schema v4, `--at` retires)

- **NetConfig v4:** new mandatory field `realm: HashCite` (map key 7) —
  the network's discovery group. Wire break of the document, same
  reasoning as §2: officer re-signs once (`net edit`), old documents are
  invalid, no `Option`. `init` generates a fresh realm id (prints it);
  `status` shows it.
- **Doors:** every member (officer first) publishes its announce with
  `realms: [doc.realm]` — the daemon's existing publish path gains the
  claim from the document.
- **Invite, three lines** (door line present when the officer knows its
  door, i.e. after `up --bind`):
  1. `meshveil-invite:<slot_hex>:<alias>` (unchanged);
  2. `pds-invite1:<crypto-id>:<genesis-fp>` (unchanged);
  3. `meshveil-door:<crypto-id-hex>:<ip>:<port>` — the issuing store's
     own door. The line's crypto-id must equal the anchor's (named
     refusal otherwise) — the door claims to be the store the anchor
     pins, consistency checked before any dial.
- **join:** parses all three (line order free — proptest), writes the
  officer peer with the door as the seed (today's `BootstrapSeed`
  mechanics unchanged), and without a door line falls back to realm
  search (mDNS same-segment; DHT `FIND_VALUE(realm_id)` cross-segment
  — plan 9 machinery). `--at` is **deleted**: old
  invites without a door line still work same-segment; cross-segment
  without a door asks for a re-invite (named failure, no hang).
- **Kick** enforcement rides the existing door poll: a kicked member's
  claim still floats in caches, but `merge_doors` filters by the allowed
  set — the door goes dark at the next policy rebuild (already true; the
  realm claim changes nothing here).

## 7. Degradation summary

| Input | Behavior |
|---|---|
| Fake realm claim | cached until expiry, never opens a session (pin), never passes `merge_doors` allowed-filter |
| Kicked member's announce | claim visible, door dark (policy rebuild) |
| Invite without door line | same-segment: mDNS finds the group; cross-segment: named failure "no door found for realm" |
| Two networks, same realm id | harmless: strangers found, genesis pin cuts them off |
| Old (pre-break) announce on the wire | decode refusal — mixed networks unsupported, both consumers re-sign in-tree |
| Fanout miss (6 peers) | probabilistic coverage; dedup makes retransmission cheap; strict delivery is a follow-up |

## 8. Tests (conventions honored)

- **connectome core (proptest):** preimage-covers-realms (mutation:
  flip one claim byte → signature dies); ≤8 limit refusal; codec
  roundtrip with/without claims; realm-index roundtrip (STORE under
  realm key, `lookup` by realm id returns the record, expiry clears
  both indexes); policy-gated realm STORE (closed realm refuses a
  non-member's STORE — mutation-pinned); mixed-algorithm routing never
  cross-matches (PqV1 key never lands in Gost2012 buckets).
- **connectome e2e:** two profiles one realm — PX carries claims, the
  runtime filter returns the claimed pair, unclaimed peer invisible; a
  joiner with **only the realm id** finds a member via
  FIND_NODE/FIND_VALUE and completes a pinned handshake.
- **meshveil core (proptest):** three-line invite parser over free line
  order; door-vs-anchor id mismatch refusal (mutation-pinned); v4 codec
  roundtrip; old-v3 document decode = named error.
- **meshveil netns smoke:** officer `init` (realm printed) → `up
  --bind` → three-line `invite` → join in another netns **without
  `--at`** (door line) → ping 5/5; plus the door-less variant
  same-segment (mDNS path).

## 9. Plans

1. **connectome plan 9:** `Announce.realms` wire break (codec, preimage,
   limit, PX rides), realm keyspace (cache second index + policy-gated
   realm STORE + `FIND_VALUE(realm_id)` wiring through the runtime),
   runtime realm filter for door selection, IPC publish with claims.
   Gates: proptest + e2e (two profiles one realm, joiner finds the group
   by realm id alone).
2. **meshveil plan:** NetConfig v4 (`doc.realm` mandatory, migration =
   officer re-signs), three-line invite, `join` without `--at`, smoke
   PASS. Depends on plan 9.

Follow-ups (named, not here): mDNS smart-proxy inside meshveil (owner's
later idea — replaces the retired IGMP-bridge idea), epidemic trees,
strict delivery, payload chunking/blob channel.
