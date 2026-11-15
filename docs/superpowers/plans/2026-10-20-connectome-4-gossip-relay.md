# Connectome Plan 4/5 — connectome-gossip + connectome-relay


> **Status:** DONE — closed 2026-10-20.
> **Landed:** main @ 246e801 plan 4 complete: gossip + relay green under all gates. Follow-up 711269a closed AEAD over the relayed pipe. `relayed.rs` remains a stub — the integration path is in tests + plan 7.
> Checkboxes below are historical (kept for audit); do not re-execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** The push plane and the forwarding plane: gossip topics (signed events, dedup, global/subnet scopes, epidemic relay) over plan-2 sessions; and the relay — bridge for sessions that cannot punch (RelayConnect control protocol, stream splicing, datagram wrap, RelayPolicy) with the in-band E2E handshake making relayed sessions end-to-end encrypted.

**Architecture:** Two new crates. `connectome-gossip` — topic/event records (dCBOR, cold path), seen-ids LRU dedup, relay-to-N-peers fanout driven by a callback for live peers (the Node owns connections, plan 5). `connectome-relay` — the control protocol (RelayConnect/Accepted/Denied/Request, dCBOR over session streams), hot-path datagram wrapper (already specced in connectome-frame §7.1 — reuse, don't redefine), stream splicing as two `tokio::io::copy_bidirectional` halves, and `RelayPolicy` trait (open/allowlist v1). The relayed session runs plan 2's `e2e` handshake over the spliced pipe before any payload moves.

**Tech Stack:** workspace crates only (crypto/frame/session/discovery); no new external deps. `rand_core06` already in session's tree for ML-KEM RNG.

**Spec:** `docs/superpowers/specs/2026-10-15-connectome-v1-design.md` (§5 gossip full incl. §5.4 usage profiles, §8 relay + RelayPolicy + §8.5 TURN note, §7.0–7.1 wire policy). Plan 4 of 5; plan 5: node+daemon+ffi.

**Plan sequence context:** Plans 5 consumes `GossipHandle`, `RelayHandle`, `RelayPolicy` naming. Gossip does NOT carry announces (§4.1 pull/push split) — pinned by test.

## Global Constraints

- Edition 2024, 1.99, MIT; crates `crates/connectome-gossip`, `crates/connectome-relay`; std/tokio.
- Topic: `TopicId = HashCite` over canonical dCBOR description `{name, schema_version}` (self-naming, spec §5.1).
- Event: dCBOR array `[topic_id, payload, published_at, publisher_triple, sig, pubkey]` — 6 elements strict; event-id = SHA-256 over the event bytes; sig covers fields 0..=3 ‖ pubkey (preimage rule as announce).
- Dedup: seen-ids LRU (default 65536 entries, plan-5 config); duplicate = not re-relayed, not delivered twice.
- Fanout: relay to N random live-session peers (default N=6, spec §5.3); "live peers" = a `PeerSource` callback returning Vec<SessionHandle> — no connection ownership in this crate.
- Relay control (spec §8.2, dCBOR arrays, session frames): `RelayConnect [target_triple]` → `RelayAccepted [session_id] | RelayDenied [reason]`; `RelayRequest [from_triple, session_id]` → `RelayAccept [] | RelayReject []`.
- Relay datagram wrapper: `[session_id: u32 BE][len: u16 BE][payload]` — **that is `connectome_frame::RelayDatagram`**; reuse, never redefine.
- One hop in v1: relays do not chain (spec §8.3); multi-hop post-v1.
- RelayPolicy trait (spec §8.4): `admit(from,to) -> Admit`, `budget(from) -> RateBudget`; impls `open` (global caps) and `allowlist`.
- Relayed sessions: after splice, both sides run `connectome_session::e2e` (initiate by the dialer) BEFORE any payload; keys then AEAD-protect frames (AEAD application is plan 5's data-path config; this plan stops at derived-keys-verified).
- Tests: in-memory channels where transport-agnostic; loopback sessions for splice; proptest on event encode/decode; golden gossip event vector.
- English; clippy -D warnings + fmt per task.

## Review Focus

1. **Dedup is load-bearing**: the same event delivered via two paths must deliver once and relay once (LRU correctness under re-insert) (Task 2).
2. **Relay splicing must not leak between bridges**: session_id routing — a datagram for bridge X never lands on bridge Y (Task 4).
3. **Relay denial is a POLICY error with reason**, not a silent drop (spec §9) (Task 4).
4. **Relayed E2E keys verified before payload**: e2e finish() failure must tear down the spliced pipe, never pass frames (Task 5).
5. **Gossip events are NOT announces**: feeding an announce-shaped record into a topic must fail schema validation (the pull/push split pinned) (Task 1).

---

### Task 1: connectome-gossip scaffold — topics + events + dedup

**Files:**
- Create: `crates/connectome-gossip/Cargo.toml`, `src/lib.rs`, `src/topic.rs`, `src/event.rs`, `src/dedup.rs`
- Modify: workspace members
- Test: `tests/gossip_records.rs`, `tests/gossip_records_proptests.rs`

**Interfaces:**
- Consumes: crypto crate (HashCite, signatures), dcbor.
- Produces:
  - `topic::TopicId::from_description(name: &str, schema_version: u32) -> TopicId` (HashCite over canonical dCBOR `{name, schema_version}` array); `topic::describe(id) -> Option<(String, u32)>` impossible (one-way) — documented.
  - `event::Event` struct `{ topic: TopicId, payload: Vec<u8>, published_at: u64, publisher: HashCite, sig: SignatureList, pubkey: CompositePublicKey }`; `sign`, `verify`, `encode/decode` (6-element array, preimage = fields 0..=3 ‖ pubkey); `event_id(&self) -> [u8; 32]` (SHA-256 over wire bytes).
  - `dedup::SeenIds::new(cap) -> insert(id) -> bool` (true = first sight).
  - Schema pin (**Review Focus 5**): `event::decode` on an announce-shaped 9-element record → Err.

- [x] **Step 1: failing tests** — topic determinism; event roundtrip + verify + tamper; dedup first/second sight; announce-shaped input rejected; proptest: encode/decode roundtrip over random payloads.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green + golden event vector**; **Step 5: commit** "gossip: topics, signed events, seen-ids dedup".

### Task 2: GossipHandle — subscribe, publish, epidemic relay

**Files:**
- Create: `src/handle.rs`
- Test: `tests/gossip_handle.rs`

**Interfaces:**
- Consumes: Task 1; `connectome_session::SessionHandle` via a `PeerSource` trait `fn peers(&self) -> Vec<SessionHandle>`.
- Produces:
  - `GossipHandle::new(PeerSource, config: GossipConfig)`; `GossipConfig { fanout: usize = 6, seen_capacity: usize = 65536 }`.
  - `subscribe(&mut self, topic) -> mpsc::Receiver<Event>`; `publish(&mut self, topic, payload, secret)` — signs, dedups, delivers locally, relays to N peers (sends `GOSSIP_EVENT [event_bytes]` frames down each session's stream).
  - `poll_incoming(&mut self)` — drains readable peer streams: parse events, dedup, deliver, relay-on (N-1 new peers), epidemic spread.
  - Frame tag: `GOSSIP_EVENT = 0x01` first byte of the frame payload (registry in gossip crate; plan 5 adds more).

- [x] **Step 1: failing tests** — two nodes over tokio duplex pipes: publish on A arrives on B once (dedup under double-delivery — **Review Focus 1**: feed the same event via two sessions, receiver gets one copy); relay-on does not echo back to the source.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "gossip: GossipHandle with epidemic fanout and dedup".

### Task 3: Relay control protocol + RelayPolicy

**Files:**
- Create: `crates/connectome-relay/Cargo.toml`, `src/lib.rs`, `src/control.rs`, `src/policy.rs`
- Modify: workspace members
- Test: `tests/control.rs`

**Interfaces:**
- Consumes: session crate (SessionHandle, frame IO pattern), discovery (HashCite).
- Produces:
  - `control::client_connect(handle, target: &HashCite, policy_check_result precomputed?) -> Result<u32, RelayError>` — sends RelayConnect, awaits Accepted{session_id} (client side).
  - `control::serve_accept(handle, self_secret, policy: &dyn RelayPolicy, bridges: BridgeTable) -> ServeOutcome` — server side of both directions (A→R and R→B); on both-accepted: splice (Task 4's fn).
  - `RelayError::Denied(reason)` (POLICY class, spec §9), `Timeout`, `Protocol`.
  - `policy::{OpenRelay {max_bridges, bytes_per_sec}, AllowlistRelay {allowed: Vec<HashCite>, ..}}` implementing `RelayPolicy { fn admit(&self, from, to) -> Admit; fn budget(&self, from) -> RateBudget }`; `Admit::{Yes, No(reason)}`; `RateBudget { bytes_per_sec: u32, burst: u32 }`.

- [x] **Step 1: failing tests** — encode/decode of all four control messages; policy admit matrices (open yes / allowlist member+stranger); denied carries reason.
- [x] **Step 2: red**; **Step 3: implement** (pure encode/decode + policy first); **Step 4: green**; **Step 5: commit** "relay: control protocol messages + RelayPolicy".

### Task 4: Bridges — splice + datagram routing

**Files:**
- Create: `src/bridge.rs`, `src/datagrams.rs`
- Test: `tests/bridge.rs`

**Interfaces:**
- Consumes: Task 3; session crate's e2e (feature `e2e`).
- Produces:
  - `BridgeTable { insert(session_id, side_a, side_b: quinn-ish stream halves) }` — session_id routing (**Review Focus 2**).
  - `splice(a_io, b_io)` — `tokio::io::copy_bidirectional` over the two accepted streams (one task per bridge; drop = teardown).
  - `datagrams::route(buf: &[u8], table) -> Route` — parse RelayDatagram header (from connectome_frame), look up session_id, forward payload; unknown id ⇒ drop+count (metric hook).

- [x] **Step 1: failing tests** — spliced pipe carries bytes end-to-end through a fake relay (loopback sessions A↔R↔B); datagram routing: two bridges, payloads land on the right one; unknown session_id counted.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "relay: bridges (splice + datagram routing by session_id)".

### Task 5: Relayed session end-to-end (dialer path + E2E over splice)

**Files:**
- Create: `src/relayed.rs`
- Test: `tests/relayed_session.rs`

**Interfaces:**
- Consumes: Task 3–4; session crate (connect, e2e, initiate_bind_on).
- Produces: `relayed::connect_via_relay(client_endpoint, peer_id, relay_candidates, secret, peer_mlkem: Option<...>) -> Result<RelayedSession>` — full path: dial relay (mode i+ii), RelayConnect, B accepts (B dials the same relay; relay bridges), **both sides run e2e over the spliced pipe** (dialer initiates), keys verified (**Review Focus 4**: e2e failure ⇒ pipe torn down before any payload), returns `RelayedSession { keys, io }`.

- [x] **Step 1: failing test** — loopback three-party: A↔R↔B relayed session, e2e keys derived equal, 64 KiB carried; tamper path: a MITM relay corrupting spliced bytes ⇒ e2e finish fails ⇒ pipe drops (payload never delivered).
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "relay: relayed session with in-band E2E (keys verified before payload)".

### Task 6: Gates + README

**Files:** README rows; full suite.

- [x] **Step 1:** workspace gates — `cargo test` (~95 expected), no_std leaf gates, clippy, fmt.
- [x] **Step 2:** README rows for gossip+relay; **Step 3:** commit "plan 4 complete: gossip + relay green under all gates".

## Out of this plan

AEAD data-path application (plan 5 config: which keys protect which frames); Node event loop and peer management (plan 5); gossip retention/storage (application layer); multi-hop relays (post-v1); TURN adapter (post-v1); reputation (post-v1).
