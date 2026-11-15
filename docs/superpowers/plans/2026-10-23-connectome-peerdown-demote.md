# PeerDown + failed-dial demote


> **Status:** DONE — closed 2026-10-23.
> **Landed:** main @ 029391c node: PeerDown on connection close + dial_failed demote.
> Checkboxes below are historical (kept for audit); do not re-execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** When a live session's QUIC connection closes, remove it from the session table and publish `PeerDown`; when a dial fails with a known discovery `Source`, demote that source's cache entries for the peer (strict policy — PeerDown does not touch the cache).

**Architecture:** `ProfileRuntime` gains `session_down` and a connection watcher spawned after `session_up` (accept path today; dial path reuses the same helper). `Profile.cache` moves behind `Mutex` so `dial_failed(id, source)` can demote without owning `&mut Profile`. Spec §4.1 "failed dials demote the source"; §6.1 PeerDown on the bus.

**Tech Stack:** existing connectome-node / session / discovery; quinn `Connection::closed()`.

**Spec:** `docs/superpowers/specs/2026-10-15-connectome-v1-design.md` §4.1, §6.1.

## Global Constraints

- Edition 2024 workspace rules; no new deps.
- Strict demote: PeerDown never demotes; only `dial_failed` with caller-supplied `Source`.
- Auth-fail accept remains silent drop (no source).

## Review Focus

1. Forced remote close delivers exactly one PeerDown and empties the table entry.
2. session_down of unknown id is a no-op (no panic, no event).
3. dial_failed demotes only the named Source; other sources for the same id remain.
4. Mutex around cache does not break persist/load or existing profile tests.
5. Watcher does not fire PeerDown if session was already taken out of the table (session_take race: still OK to publish PeerDown once if remove found it, skip event if already gone — prefer: always PeerDown only when remove succeeds).

---

### Task 1: PeerDown on connection close

**Files:**
- Modify: `crates/connectome-session/src/session.rs` — `SessionHandle::closed()`
- Modify: `crates/connectome-node/src/endpoint.rs` — `session_down`, `watch_and_down`, accept-loop wiring
- Test: `crates/connectome-node/tests/endpoint.rs`

**Interfaces:**
- Produces:
  - `SessionHandle::closed(&self) -> impl Future` (awaits quinn connection closed)
  - `ProfileRuntime::session_down(&self, id: &HashCite) -> bool` (true if removed)
  - `ProfileRuntime::watch_session(self: &Arc<Self>, handle: SessionHandle, bus: Arc<Bus>)` — spawn: await closed → if session_down → PeerDown
  - Accept path calls `watch_session` after `session_up` + PeerUp

- [x] **Step 1: failing tests** — `session_down_removes`; `peer_close_publishes_peer_down` (loopback pair, session_up + watch, close peer side, expect PeerDown + count 0)
- [x] **Step 2: red**
- [x] **Step 3: implement**
- [x] **Step 4: green**
- [x] **Step 5: commit** `node: PeerDown on connection close (session watcher)`

### Task 2: dial_failed demote + cache Mutex

**Files:**
- Modify: `crates/connectome-node/src/profile.rs` — `cache: Mutex<DiscoveryCache>`
- Modify: `crates/connectome-node/src/endpoint.rs` — `dial_failed`
- Modify: `crates/connectomed/src/main.rs`, `runtime` callers, tests that touch `profile.cache`
- Test: `crates/connectome-node/tests/endpoint.rs` (or `node_runtime.rs`)

**Interfaces:**
- Produces: `ProfileRuntime::dial_failed(&self, id: &HashCite, source: Source)` → `self.profile.cache.lock().demote(id, source)`
- Cache access everywhere goes through `.lock()`

- [x] **Step 1: failing test** — insert Dht+Dsrv for same id; dial_failed(Dht); lookup still has Dsrv only
- [x] **Step 2: red**
- [x] **Step 3: implement Mutex + dial_failed + fix call sites**
- [x] **Step 4: green + workspace gates**
- [x] **Step 5: commit** `node: dial_failed demotes discovery source (cache behind Mutex)`
