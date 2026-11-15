# Connectome Plan 3/5 — connectome-discovery


> **Status:** DONE — closed 2026-10-20.
> **Landed:** main @ c1eefd9 plan 3 complete: discovery green under all gates.
> Checkboxes below are historical (kept for audit); do not re-execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Nodes find each other: the signed Announce record (dCBOR, cache-integrity), the `Discovery` trait, and four backends — mDNS (local link), peer exchange (over open sessions), discovery server (dsrv, optional), and DHT (Kademlia-lite, server-free global) — merged by one ranked cache. Plus the `SubnetPolicy` trait (open/static tiers; the PDS-journal tier plugs in above connectome).

**Architecture:** One new crate `connectome-discovery` on `main` @ plan-2 head. Design center (spec §4): **discovery is untrusted** — announce signatures exist for cache integrity, authentication happens in the session handshake's pin. Every backend implements the same two-method trait; a `DiscoveryCache` merges, dedups `(crypto-ID, sig)`, ranks (fresh signature > direct address > relay pointer; failed dials demote sources). Pull model: discovery only answers `lookup`; gossip (plan 4) is push. Wire convention from plan 2 rulings: dCBOR positional arrays, `CBOR::to_byte_string` for all bytes, `try_from_data` decode, strict element counts.

**Tech Stack:** `mdns-sd` 0.11 (pure Rust, no systemd dep) or `swarm-discovery` (decision at Task 3 execution — pick the one with fewer deps that compiles without network in tests); `tokio`, existing workspace crates. No external DHT crate — Kademlia-lite is small and the spec pins the wire.

**Spec:** `docs/superpowers/specs/2026-10-15-connectome-v1-design.md` (§3.6 announce keys, §4 discovery full, §5.2 subnet scope, SubnetPolicy amendment 2026-10-18). Plan 3 of 5; plans 4–5: gossip+relay / node+daemon+ffi.

**Plan sequence context:** Plans 4–5 consume exactly the `Produces` interfaces below — `Announce`, `Discovery` trait, `DiscoveryCache`, `SubnetPolicy` naming freeze here.

## Global Constraints

- Edition 2024, rust-version 1.99, MIT; crate `crates/connectome-discovery`; std/tokio (NOT no_std).
- Announce record (spec §4.0) — dCBOR array, positional: `[crypto_id(triple 34B), cert_hash(cite), addresses([ip:port]), relays([triple 34B]), roles(bits u8: client=1, relay=2, dsrv=4), signed_at(u64 secs), ttl_secs(u32), sig(SignatureList bstr), pubkey(52+1952 bstr)]` — strict element count 9 on decode; signature over fields 0–6 encoded canonically (the signed preimage: all but sig+pubkey? NO — the pubkey authenticates the ID, sig covers **fields 0..=5 ‖ pubkey**; the whole array minus the sig slot is the preimage; implement `signing_preimage(&Announce) -> Vec<u8>` and pin by golden test).
- SignatureList encode/decode from `connectome_crypto::signature`; both halves mandatory; `verify_list(preimage, sig, pubkey)`.
- Role bits: `ROLE_CLIENT=1, ROLE_RELAY=2, ROLE_DSRV=4` — one place (`roles` module), spec §8.1.
- Discovery trait (spec §4.1): `publish(&self, a: &Announce)` + `lookup(&self, id: &CryptoId) -> Vec<(Announce, Source)>`; `Source` enum: `Mdns | Px | Dsrv | Dht`.
- DHT constants: k=16, record TTL default 3600 s capped by announce's own ttl_secs; XOR metric over the 32-byte digest of the crypto-ID triple; `STORE(announce)` / `FIND_VALUE(id)` / `PING` as dCBOR arrays over session streams (plan 2's SessionHandle) — **v1 DHT rides session streams, no separate transport**.
- SubnetPolicy trait (spec §5.2 amendment): `fn admit(&self, id: &CryptoId) -> bool`; impls `open` (always true) and `static` (config list). PDS-journal tier lives above — trait only here.
- Tests: loopback mDNS may be flaky in CI — mDNS tests use the library's own encode/decode + a local socket pair, no multicast assertions; DHT tested via in-memory SessionHandle loopback (plan 2's tested path); proptest on announce roundtrip; golden announce vector.
- English; commits per-task; clippy -D warnings + fmt clean per task.

## Review Focus

1. **Announce signature preimage stability**: any field reordering/whitespace change breaks old nodes — golden vector pins the exact bytes (Task 2).
2. **Expired announce must be rejected by the cache on insert** (ttl_secs vs signed_at vs now — cache-side enforcement, the cert-window trade's counterpart) (Task 2).
3. **mDNS records carry NO signature** (3.4 KiB sig doesn't fit; spec §4.1) — the mDNS backend returns `Freshness::Unverified` announces; the cache must still accept them (handshake validates) but rank them below signed ones (Task 3).
4. **DHT FIND_VALUE must not accept a forged announce** — signature verified at STORE-side insert AND cache insert (Task 5).
5. **Role bits beyond the 3 defined = hard error on decode** (spec §7.2 unknown = error) (Task 2).

---

### Task 1: Crate scaffold + Announce record + roles

**Files:**
- Create: `crates/connectome-discovery/Cargo.toml`, `src/lib.rs`, `src/announce.rs`, `src/roles.rs`
- Modify: workspace `Cargo.toml` (member)
- Test: `tests/announce.rs`

**Interfaces:**
- Consumes: `connectome_crypto::{hashcite::HashCite, cryptoid::crypto_id, signature::{CompositeSecretKey, SignatureList, verify_list, ED_PK, MLDSA_PK}}`, `connectome_frame` constants.
- Produces:
  - `roles` module: `ROLE_CLIENT: u8 = 1; ROLE_RELAY: u8 = 2; ROLE_DSRV: u8 = 4;` + `Roles(u8)` newtype with `has(self, bit)`, `client()`, `relay()`, `dsrv()` constructors; decode rejects any bit outside `0b111`.
  - `Announce { crypto_id: HashCite, cert_hash: HashCite, addresses: Vec<SocketAddr>, relays: Vec<HashCite>, roles: Roles, signed_at: u64, ttl_secs: u32, sig: SignatureList, pubkey: CompositePublicKey }`
  - `Announce::sign(&mut self, secret)` fills `sig` over `signing_preimage`; `Announce::verify(&self) -> bool`; `Announce::encode/decode` (dCBOR array, 9 elements, strict); `Announce::expired(&self, now) -> bool`.
  - `announce::is_self_consistent(&a) -> bool` — pubkey hashes to crypto_id (cheap first check).

- [x] **Step 1: failing tests** — roundtrip; unknown role bits rejected; wrong element count rejected; `is_self_consistent` false on mismatched key; expired() math; preimage stability (same announce → same preimage bytes twice).
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "discovery: Announce record, roles, signing preimage".

### Task 2: Golden vector + cache (merge, dedup, rank, expiry)

**Files:**
- Create: `src/cache.rs`, `tests/vectors/announce.hex` (captured), `tests/announce_golden.rs`
- Test: `tests/cache.rs`

**Interfaces:**
- Consumes: Task 1.
- Produces:
  - `DiscoveryCache { insert(&mut self, a: Announce, source: Source, now: u64) -> Result<(), CacheError>; lookup(&self, id: &CryptoId) -> Vec<&Announce>; demote(&mut self, id: &CryptoId, source: Source); size(&self) -> usize }`
  - Cache rules: dedup by `(crypto_id, sig-hash)`; expired-at-insert rejected (`CacheError::Expired`); **Freshness**: signed announces rank above `Source::Mdns`-unverified ones; per-entry TTL = min(announce.ttl_secs, CACHE_MAX_TTL=3600); capacity 4096, evict oldest-expired-first.
  - `CacheError { Expired, Malformed, Full }`.

- [x] **Step 1: failing tests** — dedup on identical announce; **Review Focus 2** (expired at insert → Err); fresh-signed ranks above mdns-unverified; demote drops source; capacity eviction.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green + capture golden** (fixed-identity announce bytes → `tests/vectors/announce.hex`, golden test asserts byte-stability — **Review Focus 1**); **Step 5: commit** "discovery: ranked cache with expiry and golden announce vector".

### Task 3: mDNS backend (local link)

**Files:**
- Create: `src/mdns.rs`
- Modify: `Cargo.toml` (mdns crate dep)
- Test: `tests/mdns_encode.rs`

**Interfaces:**
- Consumes: Task 1–2; session crate's `cert::cert_crypto_id` for the TXT cert-hash.
- Produces: `mdns::MdnsDiscovery` implementing `Discovery` — `publish` announces `_connectome._udp.local.` with instance name = base32 (RFC 4648 no-pad) of the 34-byte wire triple (55 chars, spec §4.1), TXT = `v=1` + cert-hash hex; `lookup` polls the library's browse stream and decodes records into `Freshness::Unverified` announces (no signature on the wire — spec §4.1; IP from source).
- Encoding helpers public for tests: `mdns::instance_name(&CryptoId) -> String`, `mdns::decode_instance(&str) -> Option<CryptoId>`.

- [x] **Step 1: failing tests** — instance name is 55 chars, roundtrips; **Review Focus 3**: decoded announces marked unverified; wrong-length instance names rejected.
- [x] **Step 2: red**; **Step 3: implement** (browse/publish wired to the mdns crate; a `poll()` method drains events into the cache — no background task in the library, the Node drives it, plan 5); **Step 4: green**; **Step 5: commit** "discovery: mDNS backend (local link, unverified freshness)".

### Task 4: Peer exchange + SubnetPolicy

**Files:**
- Create: `src/px.rs`, `src/policy.rs`
- Test: `tests/px.rs`, `tests/policy.rs`

**Interfaces:**
- Consumes: Task 1–2; `connectome_session::SessionHandle` (plan 2) for the request/response stream.
- Produces:
  - `px::request(handle: &SessionHandle, known: &[CryptoId], want: usize) -> Result<Vec<Announce>, SessionError>` — sends `PX_REQUEST [known..., want]`, reads `PX_RESPONSE [announce...]` (dCBOR arrays over the session stream, u32-framed like bind proofs — reuse session's frame helpers if public, else local copies); every returned announce verified at cache insert (responder never re-signs — spec §4.1).
  - `px::respond(request_bytes, cache: &DiscoveryCache, my_view: usize) -> Vec<u8>` — pure function serving side.
  - `policy::OpenPolicy` / `policy::StaticPolicy(Vec<CryptoId>)` implementing `SubnetPolicy { fn admit(&self, id: &CryptoId) -> bool; fn tier(&self) -> &'static str }` — `"open"` / `"static"`; the PDS-journal tier is a doc-comment note pointing above connectome.

- [x] **Step 1: failing tests** — request encodes/decodes; respond serves fresh announces from a seeded cache, skips expired, caps at `want`; StaticPolicy admits only listed IDs; OpenPolicy admits all.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "discovery: peer exchange + SubnetPolicy tiers".

### Task 5: DHT (Kademlia-lite) + dsrv

**Files:**
- Create: `src/dht.rs`, `src/dsrv.rs`
- Test: `tests/dht.rs`, `tests/dsrv.rs`

**Interfaces:**
- Consumes: Task 1–2; `connectome_session::{SessionHandle, session::connect}` (in-memory loopback for tests).
- Produces:
  - `dht::DhtNode { new(my_id, cache) ; store(handle, announce) ; find_value(handle, id) -> Vec<Announce> ; ping(handle) -> bool }` — wire: `DHT_STORE [announce]`, `DHT_FIND_VALUE [id_triple]` → `[announce...]` (empty = not found), `DHT_PING []` → `[]`; k=16, XOR metric on digest bytes; **signature verified before accepting STORE** (**Review Focus 4**).
  - `dht::route_toward(my_id, target) -> ordering` helper: candidates sorted by XOR distance (pure fn, unit-tested without network).
  - `dsrv::DsrvServer { new(cache) ; handle_request(bytes) -> Vec<u8> }` — pure request/response: `PUT(announce)` / `GET(id)`; signature + TTL checks; rate-limit hook is a plan-5 config, documented.
  - Both reuse the session frame IO pattern.

- [x] **Step 1: failing tests** — route_toward orders by XOR distance (property test); DHT loopback: 3 nodes, A stores, C finds via B (signature verified); forged announce rejected at STORE; dsrv PUT/GET roundtrip, expired rejected.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "discovery: DHT Kademlia-lite + dsrv".

### Task 6: Facade + gates + README

**Files:**
- Create: `src/facade.rs` (merge point), modify README crate table
- Test: full suite

**Interfaces:**
- Produces: `discovery::Facade { sources: Vec<Box<dyn Discovery>>, cache: DiscoveryCache }` — `publish` fans out to all sources; `lookup` merges per-source results through the cache's ranking. This is what plan 5's Node holds.

- [x] **Step 1:** workspace gates — `cargo test` (~70 expected), leaf no_std gates, clippy -D warnings, fmt.
- [x] **Step 2:** facade unit test: two fake sources (in-test structs), merged ranking.
- [x] **Step 3:** README row; **Step 4:** commit "plan 3 complete: discovery green under all gates".

## Out of this plan

Gossip push plane (plan 4); relay data path (plan 4); daemon config wiring of policies/rate-limits (plan 5); mDNS multicast integration tests (CI-flaky, manual); ACP anti-Sybil (v2); bootstrap-node discovery for first-join (plan 5 config: pinned dsrv/relay addresses serve as bootstrap).
