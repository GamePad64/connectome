# Connectome Plan 7 — Outbound dial + discovery/relay daemon wiring

> **Status: DONE** (2026-10-24). Commits: `d093921` dial; `0049bd1` dial_via;
> `4832439` relay role; `b147b5f` PX; `bc52b27` IPC dial/announce; docs close
> in the plan-7-complete commit. Known follow-up: compose `announce.relays` →
> `dial_via` into `ProfileRuntime::dial` (RelayedPipe stays separate from QUIC
> session table — ruling A).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Close the remaining v1 *runtime* gap: a node can **dial** a peer by crypto-ID end-to-end (spec §4.3), wire PX over live sessions, run the relay control path inside the daemon when the profile has the relay role, and expose `dial` / `announce` over IPC. Library pieces (session::connect, punch, control, bridge, e2e, secure, cache demote) already exist — this plan **composes** them.

**Architecture:** `ProfileRuntime` gains `dial(id)` that walks ranked cache candidates → direct QUIC (`session::connect`) → hole punch (`punch::holes`) → relay fallback (`relayed::dial_via`). Successful dials call `session_up` + `watch_session` + `PeerUp`. Failed dials with a known `Source` call `dial_failed`. Daemon: signed local announce into cache + mDNS (already partially there); PX request/response on a control stream after PeerUp; optional relay accept path when roles include relay. IPC adds `dial` and `announce` commands.

**Tech Stack:** existing workspace crates only; no new deps.

**Spec:** `docs/superpowers/specs/2026-10-15-connectome-v1-design.md` §4.3 dial, §4.1 PX + cache ranking, §8 relay control/data, §6.1 Node, §6.2 IPC.

**Prerequisite (landed):** plans 1–6 DONE; PeerDown+demote DONE; mDNS local announce DONE. Head: `07fc373`.

## Global Constraints

- Edition 2024 workspace rules; English; clippy `-D warnings`; tests ≥ code on new modules.
- Strict demote: only `dial_failed(id, source)` touches cache; PeerDown never demotes (plan PeerDown).
- Discovery untrusted: dial success = bind-proof only; forged announce → failed dial, not impersonation.
- One hop relay only (spec §8.3).
- Shared-endpoint multi-profile cert resolver stays the v1 trade (per-profile endpoints) unless Task 5 explicitly lands a single UDP socket — default: keep per-profile endpoints, document.
- Gossip multi-profile publish remains first-profile-only until a follow-up; this plan does not expand it.

## Review Focus

1. **Two-node loopback dial** by crypto-ID with only a cache hit (address from announce) yields PeerUp on both sides and a live session table entry.
2. **All direct candidates fail → relay path** runs control + e2e + AEAD; plaintext never visible on the relay splice (reuse secure tests).
3. **dial_failed demotes only the Source that failed** when connect returns error after a cache-sourced attempt.
4. **PX over a live session** inserts foreign signed announces into the peer's cache without re-signing.
5. **IPC `dial` errors are values** (`{err: text}`), never panics; unknown crypto-ID / no candidates → clear err.

## File map

| File | Role |
|---|---|
| `crates/connectome-node/src/dial.rs` | **Create** — ranked dial orchestration |
| `crates/connectome-node/src/endpoint.rs` | Hold `Endpoint` on runtime; call dial; expose dial API |
| `crates/connectome-relay/src/relayed.rs` | **Fill** — `dial_via(relay_session, target, secret) → Session-like pipe` |
| `crates/connectome-discovery/src/px.rs` | Already has encode/respond; node wires streams |
| `crates/connectomed/src/main.rs` | PX tick, relay role loop, announce publish |
| `crates/connectomed/src/ipc.rs` | `dial`, `announce` commands |
| `crates/connectomed/src/bin/connectomectl.rs` | CLI surface for new cmds |
| Tests | `node/tests/dial.rs`, extend `relayed_session`, `ipc`, `px` integration |

---

### Task 1: ProfileRuntime holds the Endpoint + dial surface

**Files:**
- Modify: `crates/connectome-node/src/endpoint.rs`
- Create: `crates/connectome-node/src/dial.rs`
- Modify: `crates/connectome-node/src/lib.rs` (`pub mod dial`)
- Test: `crates/connectome-node/tests/dial.rs`

**Interfaces:**
- Consumes: `session::connect`, `punch::holes`, `Profile.cache`, `dial_failed`, `session_up`, `watch_session`, `Bus`
- Produces:
  - `ProfileRuntime` stores `endpoint: quinn::Endpoint` (cloneable handle) alongside sessions
  - `pub async fn dial(&self, id: &HashCite, bus: &Arc<Bus>) -> Result<SessionHandle, DialError>`
  - `DialError { NoCandidates, AllFailed, Auth, Io(...) }` — map to IPC strings later
  - Dial algorithm (spec §4.3):
    1. `cache.lock().lookup(id)` → ranked `&Announce` list (clone addresses + relays + remember Source per entry via cache API — if cache only returns announces, extend lookup to return `(Announce, Source)` **or** track last Source in dial by re-querying; prefer extending `DiscoveryCache::lookup_with_source(id) -> Vec<(Announce, Source)>` if not present)
    2. For each announce with non-empty `addresses`: `session::connect(&endpoint, id, addrs, &secret)`; on Ok → session_up, watch, PeerUp, return; on Err → `dial_failed(id, source)`
    3. Optional punch: if still failing and addresses non-empty, `punch::holes` once with those candidates (same demote on fail)
    4. For each `relays[]` crypto-ID: ensure session to relay (recursive dial **depth 1 only** — if relay not in table, try direct addresses of relay announce only, no nested relay); then `relayed::dial_via`; on Ok treat as session_up
    5. Else `DialError::AllFailed`

- [x] **Step 1: Write failing tests** in `tests/dial.rs`:
  - `dial_loopback_two_nodes_peer_up` — bind A and B, insert B's announce (signed, loopback addr) into A's cache as `Source::Dht`, `A.dial(B_id)` → both session_count ≥ 1, bus gets PeerUp(B) on A
  - `dial_no_candidates_errors` — empty cache → `DialError::NoCandidates`
  - `dial_failed_demotes_source` — announce with blackhole address `Source::Mdns` → after dial fail, that source gone from cache for id (reuse demote semantics)

- [x] **Step 2: Run tests — expect FAIL** (no `dial` yet)

```bash
cargo test -p connectome-node --test dial
```

- [x] **Step 3: Implement** `dial.rs` + endpoint storage of `Endpoint` (adjust `bind` to keep endpoint inside `ProfileRuntime` **or** pass `&Endpoint` into `dial` — prefer storing so accept loop and dial share one; update `spawn_accept_loop` accordingly; fix daemon call sites)

- [x] **Step 4: Green**

```bash
cargo test -p connectome-node
cargo clippy -p connectome-node --all-targets -- -D warnings
```

- [x] **Step 5: Commit**

```bash
git add crates/connectome-node
git commit -m "node: outbound dial by crypto-ID (cache → connect → punch → demote)"
```

Landed: `d093921`. Note: step 4 relay arm deferred — `dial()` stops after punch → AllFailed; `relayed::dial_via` is the library API (Task 2). Ruling (A): QUIC session table only.

---

### Task 2: Fill `relayed::dial_via` (compose control + splice + e2e + secure)

**Files:**
- Modify: `crates/connectome-relay/src/relayed.rs` (replace stub)
- Test: extend `crates/connectome-relay/tests/relayed_session.rs` **or** add `tests/relayed_dial.rs`
- Consumed by Task 1 step 4 relay branch (may land Task 2 before finishing Task 1 relay arm)

**Interfaces:**
- Produces:
  - `pub async fn dial_via(
        relay: &SessionHandle,
        target: &HashCite,
        local_secret: &CompositeSecretKey,
        target_static_mlkem: Option<&[u8]>, // None → classical downgrade flagged
    ) -> Result<RelayedPipe, SessionError>`
  - `RelayedPipe` — holds AEAD reader/writer over the spliced stream halves after e2e; exposes `send_chunk` / `recv_chunk` (or AsyncRead/Write adapters). For v1 node session table, either:
    - **(A)** store `RelayedPipe` separately from QUIC `SessionHandle`, or
    - **(B)** only use relayed path for a dedicated IPC/test API in this plan and keep `SessionHandle` for direct/punch only
  - **Ruling for this plan (builder call):** **(A)** — `ProfileRuntime` session table stays QUIC-only; add `relayed: Mutex<HashMap<Vec<u8>, RelayedPipe>>` **or** return `DialOutcome::Direct(SessionHandle) | DialOutcome::Relayed(RelayedPipe)` from `dial` and let callers choose. Prefer `DialOutcome` enum so gossip PeerSource stays QUIC sessions only (relayed gossip is post-this-plan).
- Control flow on dialer: open bi on `relay` → send `ControlMsg::Connect { target }` → read Accepted|Denied → open data stream (or reuse per test shape) → run `e2e` initiator → wrap secure.
- Responder path is Task 3 (daemon/node relay role).

- [x] **Step 1: Failing test** — `dial_via_e2e_aead_roundtrip`: existing loopback R, A dial_via to B, send_chunk b"hello", B recv; tampered ciphertext rejected

- [x] **Step 2: Red**; **Step 3: Implement relayed.rs**; **Step 4: Green**; **Step 5: Commit** `relay: dial_via (control + e2e + AEAD pipe)`

Landed: `0049bd1`.

---

### Task 3: Node/daemon relay role — accept RelayConnect and bridge

**Files:**
- Modify: `crates/connectome-node/src/endpoint.rs` or new `relay_role.rs`
- Modify: `crates/connectomed/src/main.rs`
- Test: `crates/connectome-node/tests/relay_role.rs` (three endpoints A,R,B)

**Interfaces:**
- When config/profile roles include relay (v1: config key `roles = ["relay"]` on a profile **or** always-on bridge service behind feature — **default: config `relay = true` on profile**):
  - On each live session, accept an extra control stream tagged relay OR demux first frame tag
  - On `Connect { target }`: `policy.admit`; if target in session table → `BridgeTable::register` + splice; send `Request` to B; on B Accept → splice_one both ways; on deny → `Denied { reason }`
- `DaemonState.bridges` increments/decrements with bridge lifecycle
- RelayPolicy: `OpenRelay` default

- [x] **Step 1: Failing test** three-node bridge establishes and carries e2e payload
- [x] **Step 2–4: implement + green**
- [x] **Step 5: Commit** `node/daemon: relay role accept + bridge splice`

Landed: `4832439`.

---

### Task 4: Peer exchange over live sessions

**Files:**
- Modify: `crates/connectome-node/src/endpoint.rs` (or `px_tick.rs`)
- Modify: `crates/connectomed/src/main.rs` — periodic PX with live peers
- Test: `crates/connectome-node/tests/px_wire.rs`

**Interfaces:**
- After PeerUp (or on interval): open stream, write PX request (`px::encode_request`), peer responds with `px::respond` over its cache, requester `decode_response` + `cache.insert(..., Source::Px, now)`
- Both sides: respond handler on inbound PX streams (frame tag or first-byte convention — pick one byte `PX_REQ=0x50` / document in frame if needed; cold path dCBOR already in px module — length-prefixed raw is fine matching gossip)

- [x] **Step 1: Failing test** — A has announce X in cache; session A↔B; PX tick on B → B cache lookup X nonempty
- [x] **Step 2–4**; **Step 5: Commit** `node: peer exchange over live sessions`

Landed: `b147b5f`. When `relay=true`, relay accept_bi demuxes `PX_REQ`; else `spawn_px` full loops.

---

### Task 5: Signed announce publish + IPC dial/announce + ctl

**Files:**
- Modify: `crates/connectomed/src/main.rs` — build signed Announce for default profile (addrs from local_addr, roles from config, ttl 3600), insert Source::Dht-local or a new `Source` — **use existing**; also `mdns.register` already; publish into cache for PX answers
- Modify: `crates/connectomed/src/ipc.rs` — cmds `dial`, `announce`
- Modify: `crates/connectomed/src/bin/connectomectl.rs`
- Test: `crates/connectomed/tests/ipc.rs` extended; optional integration ignored-in-CI two-process test

**Interfaces:**
- IPC `dial`: args `[profile, crypto_id_hex]` → ok `{ "peer": hex }` | err
- IPC `announce`: args `[profile]` → rebuild+sign announce, publish to facade/cache+mdns; ok `"published"`
- Hex form: lowercase 68-char triple (spec §3.1); reject wrong length

- [x] **Step 1: Failing IPC tests** for dial unknown id, announce ok shape
- [x] **Step 2–4**; **Step 5: Commit** `connectomed: IPC dial/announce + signed local publish`

Landed: `bc52b27`.

---

### Task 6: Gates + README + status

**Files:** `README.md`, this plan checkboxes, optional `docs/superpowers/STATUS.md`

- [x] **Step 1:**

```bash
cargo test --workspace
cargo build -p connectome-crypto --no-default-features
cargo build -p connectome-frame --no-default-features
cargo clippy --all-targets -- -D warnings
```

Expected: all pass. Verified 2026-10-24: **132 tests**, no_std crypto/frame, clippy green.

- [x] **Step 2:** README — document `connectomectl dial <hex>`, announce, and that v1 dial path is live
- [x] **Step 3:** Mark this plan DONE in header when merged; commit `plan 7 complete: dial path + PX + relay role wired`

## Out of this plan

- Shared single UDP endpoint + cert resolver (still v1 trade / post-7 polish)
- DHT iterative FIND_VALUE over sessions (codec exists; routing table maintenance)
- dsrv long-running server mode in daemon
- WebTransport, successor records, multi-hop relay, gossip multi-profile
- Windows named-pipe accept loop packaging
- FFI dial export
- Compose `announce.relays` into `ProfileRuntime::dial` (library + role ready; dial stops at punch)

## Self-review notes (author)

- Spec §4.3 fully owned by Tasks 1–3; §4.1 PX by Task 4; §6.2 IPC by Task 5.
- `relayed.rs` stub explicitly closed in Task 2 (plan 4 leftover).
- Review Focus items pinned to Tasks 1, 2, 1, 4, 5 respectively.
- DialOutcome keeps gossip on real QUIC sessions (no fake PeerSource over AEAD pipes).
