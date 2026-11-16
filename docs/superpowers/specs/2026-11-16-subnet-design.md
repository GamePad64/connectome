# Connectome subnets — self-claimed groups over discovery + gossip

**Date:** 2026-11-16
**Status:** Approved design (brainstorm 2026-11-16); plans 9–10 + meshveil consumption to follow.
**Language:** English; conversation with the owner in Russian.

## 1. What a subnet is

A **subnet** is an application-named set of nodes — "a multicast group over
the Internet". The subnet id is a **free HashCite** (34-byte wire form, like
a crypto-id): connectome only carries the bytes, the application chooses the
value (a pds store picks one, a meshveil document carries one, a family may
share one id across several stores, a public app gives all its instances one
id — the bitcoin-like case). Nothing derives it, nothing registries it.
Duplicate ids across unrelated networks are possible and harmless: a joiner
may reach strangers, the genesis-pin handshake cuts them off.

A subnet is **not**:

- a routing domain (no tunneling, no address plan — meshveil `prefixes` and
  connectome `SubnetPolicy` stay unrelated as before);
- an authority (membership is whoever the application admits — see §3);
- a DHT keyspace (v1 lookup is a local claim filter, see §5; the hash-keyed
  index is plan 10).

Two consumption classes are named up front so the entity does not fuse with
the meshveil case:

- **Closed group** (meshveil, pds): membership = the application's document
  (rights log / NetConfig), injected through the existing `SubnetPolicy`
  slot (`admit(id) -> bool`).
- **Open group** (bitcoin-like): every instance claims one public subnet,
  policy = `OpenPolicy`; trust in *messages* is the publisher's signature,
  trust in *doors* is the handshake pin.

## 2. Claim: `Announce.subnets` (wire break)

`Announce` gains `pub subnets: Vec<HashCite>` — a **self-claim** ("I serve
these subnets"). Rules:

- **Wire break, deliberate.** The field is mandatory (empty vec = no
  subnets, encoded as an empty array, field present). `signing_preimage`
  changes; every old announce signature dies. Consumers are two (pds,
  meshveil), both in-tree, both re-signed on next publish; caches heal
  within one TTL. No `Option` field — one break now instead of permanent
  optionality.
- dCBOR byte-string encoding via `CBOR::to_byte_string`, positional
  array rules as everywhere.
- **Limit: at most 8 subnets per announce** — an announce stays small and
  the claim list is not a spam vector. Refusal is named
  (`TooManySubnets`).
- The claim proves nothing: any node may claim any subnet. The claim is a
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

## 4. Naming a topic: subnet = gossip group

A subnet is addressable as a **gossip topic**: `TopicId` already wraps a
`HashCite`, so publishing into a subnet is `publish(&subnet_id, payload,
secret)` — signed events, `event_id` dedup (`SeenIds`, default capacity
65536), fanout over QUIC sessions (default 6). Delivery is gossipsub-style
flood: probabilistic coverage, made robust by dedup (retransmits are cheap)
— the bitcoin trade. Named follow-ups, not this design: strict delivery
(ACK/arq layer), epidemic broadcast trees, payload chunking for large
events ("blob RPC" stays spec §12 out-of-scope).

## 5. Lookup v1: local claim filter (honest boundary)

Finding "nodes of subnet X" v1 = **filtering the local cache** by claim:

- mDNS delivers same-segment announces themselves — a joiner just filters;
- PX brings whole announces over dialed sessions (needs one session —
  cannot bootstrap from emptiness);
- the DHT keys records by node id (FIND_NODE) — "all records with claim X"
  is a local scan, not a lookup.

**Consequence, stated plainly:** cross-segment zero-address bootstrap is
**best-effort** in v1, not guaranteed. Guaranteed bootstrap carries an
optional door in the invite (meshveil §6). The hash-keyed fix is **plan
10**: DHT `STORE`/`FIND_VALUE` under `hash(subnet-id)`, values = member
announce records — one lookup finds the group at any scale (the
bitcoin-like case's real requirement). Until 10 lands, public-app scale is
served by mDNS + doors, honestly labeled thin.

## 6. meshveil consumption (schema v4, `--at` retires)

- **NetConfig v4:** new mandatory field `subnet: HashCite` (map key 7) —
  the network's discovery group. Wire break of the document, same
  reasoning as §2: officer re-signs once (`net edit`), old documents are
  invalid, no `Option`. `init` generates a fresh subnet id (prints it);
  `status` shows it.
- **Doors:** every member (officer first) publishes its announce with
  `subnets: [doc.subnet]` — the daemon's existing publish path gains the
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
  mechanics unchanged), and without a door line falls back to subnet
  search (mDNS same-segment; best-effort). `--at` is **deleted**: old
  invites without a door line still work same-segment; cross-segment
  without a door asks for a re-invite (named failure, no hang).
- **Kick** enforcement rides the existing door poll: a kicked member's
  claim still floats in caches, but `merge_doors` filters by the allowed
  set — the door goes dark at the next policy rebuild (already true; the
  subnet claim changes nothing here).

## 7. Degradation summary

| Input | Behavior |
|---|---|
| Fake subnet claim | cached until expiry, never opens a session (pin), never passes `merge_doors` allowed-filter |
| Kicked member's announce | claim visible, door dark (policy rebuild) |
| Invite without door line | same-segment: mDNS finds the group; cross-segment: named failure "no door found for subnet" |
| Two networks, same subnet id | harmless: strangers found, genesis pin cuts them off |
| Old (pre-break) announce on the wire | decode refusal — mixed networks unsupported, both consumers re-sign in-tree |
| Fanout miss (6 peers) | probabilistic coverage; dedup makes retransmission cheap; strict delivery is a follow-up |

## 8. Tests (conventions honored)

- **connectome core (proptest):** preimage-covers-subnets (mutation:
  flip one claim byte → signature dies); ≤8 limit refusal; codec
  roundtrip with/without claims; `OpenPolicy` admission of claimed
  records.
- **connectome e2e:** two profiles one subnet — PX carries claims,
  runtime filter returns the claimed pair, unclaimed peer invisible.
- **meshveil core (proptest):** three-line invite parser over free line
  order; door-vs-anchor id mismatch refusal (mutation-pinned); v4 codec
  roundtrip; old-v3 document decode = named error.
- **meshveil netns smoke:** officer `init` (subnet printed) → `up
  --bind` → three-line `invite` → join in another netns **without
  `--at`** (door line) → ping 5/5; plus the door-less variant
  same-segment (mDNS path).

## 9. Plans

1. **connectome plan 9:** `Announce.subnets` wire break (codec, preimage,
   limit, PX rides), runtime subnet filter for door selection, IPC
   publish with claims. Gates: proptest + e2e.
2. **connectome plan 10:** DHT `STORE`/`FIND_VALUE` under
   `hash(subnet-id)` — cross-segment group lookup at scale.
3. **meshveil plan:** NetConfig v4 (`doc.subnet` mandatory, migration =
   officer re-signs), three-line invite, `join` without `--at`, smoke
   PASS. Depends on plan 9.

Follow-ups (named, not here): mDNS smart-proxy inside meshveil (owner's
later idea — replaces the retired IGMP-bridge idea), epidemic trees,
strict delivery, payload chunking/blob channel.
