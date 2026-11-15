# Connectome Plan 5/5 — connectome-node + connectomed + connectome-ffi


> **Status:** DONE (v1 slice closed; runtime polish continues) — closed 2026-10-20.
> **Landed:** main @ d83a40d plan 5 complete. Post-close wiring on main: accept loops, gossip ingest, publish queue, mDNS poll, graceful shutdown, live peer counts (through 427d6c8). Gaps deferred to plan 7: outbound dial, shared-endpoint, PX/DHT/relay daemon wiring.
> Checkboxes below are historical (kept for audit); do not re-execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** The runtime and its shells: `connectome-node` (profiles = trust domains, event loop over sessions+discovery+gossip, roles), the `connectomed` daemon (multi-profile, config file, IPC), `connectomectl` (CLI), and `connectome-ffi` (C ABI). This closes v1.

**Architecture:** `connectome-node` wraps a shared quinn Endpoint (cert-resolver selects profile by dialed crypto-ID — ClientHello SNI carries the target), a `Node` per profile (identity + DiscoveryCache + GossipHandle + session table), an event loop driving mDNS poll / discovery maintenance / gossip ingest / relay data path. The daemon hosts N Nodes over one endpoint and speaks dCBOR-over-unix-socket IPC; CLI is a thin client. FFI exposes opaque node handles with a polling event model.

**Tech Stack:** workspace crates; `clap` (CLI); `toml` (config); cbindgen (ffi header, build-time optional — hand-written header acceptable for v1); no new runtime deps beyond those.

**Spec:** `docs/superpowers/specs/2026-10-15-connectome-v1-design.md` (§6 runtime/daemon/ffi, §2 shared endpoint + profiles, §8.4 policy config, §9 errors). Plan 5 of 5 — closes v1 scope.

**Plan sequence context:** v1 terminal plan. Everything from plans 1–4 composes here.

## Global Constraints

- Edition 2024, 1.99, MIT; crates `connectome-node`, `connectomed` (bin), `connectome-ffi` (cdylib).
- Profiles: one seed file per profile (0600, `connectome_crypto::seedfile`), config TOML at `~/.config/connectome/config.toml` (secrets ONLY in seed files); default profile `default`.
- Node event model: `NodeEvent` enum via mpsc (PeerUp/PeerDown/TopicEvent/RelayLoad); graceful shutdown (stop accepting → drain → persist cache dir → close).
- Shared endpoint: one UDP socket per daemon; per-profile certs selected by `ResolvesServerCert`-style resolver keyed on the ClientHello's connectome target extension — v1 simplification allowed: server accepts on ONE endpoint, profile chosen by ALPN+first-stream bind-proof (the cert is per-endpoint throwaway ECDSA; the *identity* is the bind proof). Document as v1 trade (spec §6.1's resolver note).
- IPC: unix domain socket `~/.config/connectome/connectomed.sock`; dCBOR messages `{cmd: text, args: map}` → `{ok: value} | {err: text}`; commands: `status`, `peers`, `topics`, `publish`, `relay-status`.
- CLI: `connectomectl <cmd>` via the IPC socket; `--dir` overrides config root.
- Tests: everything loopback/in-memory; no daemon process spawning in unit tests (IPC handler is a pure fn over state).

## Review Focus

1. **Profiles isolate identities**: two profiles on one daemon must present different crypto-IDs to peers (bind proofs signed by different keys) (Task 2).
2. **Graceful shutdown persists the discovery cache** and does not lose queued gossip events (Task 3).
3. **IPC errors are values** (`{err: text}`), never panics across the socket (Task 4).
4. **FFI boundary catches panics** (`catch_unwind` around every export) (Task 5).
5. **Seed-file perms enforced on load** (plan 1's rule) at Node startup — a 0644 seed refuses to boot the profile (Task 2).

---

### Task 1: connectome-node scaffold — Node struct, profiles, event loop skeleton

**Files:**
- Create: `crates/connectome-node/Cargo.toml`, `src/lib.rs`, `src/node.rs`, `src/profile.rs`, `src/events.rs`
- Modify: workspace members
- Test: `tests/node_profiles.rs`

**Interfaces:**
- Consumes: all four crates.
- Produces:
  - `profile::Profile { name, secret: CompositeSecretKey, cache: DiscoveryCache }`; `Profile::load(name, dir)` via seedfile (0600 enforce on load — **Review Focus 5**); `Profile::create(name, dir)`.
  - `node::Node { profile, sessions: Mutex<HashMap<HashCite, SessionHandle>> }` with `dial(&self, id, addrs)`, `accept_loop_spawn(&self, endpoint)` skeleton.
  - `events::NodeEvent { PeerUp(HashCite), PeerDown(HashCite), TopicEvent(gossip::Event), RelayLoad(u64) }`; `events::Bus` (mpsc fanout to N subscribers).

- [x] **Step 1: failing tests** — create/load profile roundtrip; 0644 seed refused (chmod in test); two profiles = two distinct crypto-IDs (**Review Focus 1**); Bus delivers to 2 subscribers.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "node: profiles, Node struct, event bus".

### Task 2: Node runtime loop — sessions, discovery wiring, gossip plumbing

**Files:**
- Create: `src/loop.rs` (module `runtime`), `src/wire_framing.rs` (shared u32-frame helpers now pub)
- Test: `tests/node_runtime.rs`

**Interfaces:**
- Consumes: Task 1; session (connect/accept), discovery (Facade/mDNS poll), gossip (GossipHandle+PeerSource over Node's session table).
- Produces: `runtime::NodeRuntime::spawn(Arc<Node>, endpoint, config) -> RuntimeHandle { events, shutdown() }` — drives: accept loop (bind-proof sessions into table, PeerUp/Down), mDNS poll interval, gossip PeerSource impl backed by the session table, discovery Facade lookups on dial-miss. Graceful shutdown: flag → loop exits → **cache persisted** to `{dir}/cache.bin` (bincode? no — dCBOR byte strings; v1: serialize announces array) (**Review Focus 2**), reload on boot.

- [x] **Step 1: failing tests** — two Nodes on loopback: dial via Facade cache hit → session in table + PeerUp event; shutdown persists cache; reboot reloads and answers lookup without network.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** "node: runtime loop (accept/discovery/gossip), cache persistence".

### Task 3: connectomed daemon + IPC + connectomectl

**Files:**
- Create: `crates/connectomed/Cargo.toml`, `src/main.rs`, `src/ipc.rs`, `src/config.rs`; `crates/connectomed/src/bin/connectomectl.rs` (or separate bin in same crate)
- Test: `tests/ipc.rs`

**Interfaces:**
- Consumes: Task 1–2.
- Produces:
  - `config::Config { profiles: Vec<ProfileConfig>, relays: RelayConfig, dsrv: Option<String> }` — TOML parse/serialize.
  - `ipc::handle(state: &DaemonState, request_bytes) -> Vec<u8>` — pure fn (**Review Focus 3**): status/peers/topics/publish/relay-status; unix socket listener in main.rs wraps it.
  - `connectomectl` binary: connects to socket, sends request, prints reply; `status/peers/topics/publish/relay-status` subcommands.
- Daemon main: config load → profiles load → runtime spawn → IPC serve loop.

- [x] **Step 1: failing tests** — config TOML roundtrip; ipc::handle status returns profile names + tiers; publish routes into gossip handle; errors as `{err}` values (**Review Focus 3**).
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green + manual smoke doc in README (how to run daemon + ctl)**; **Step 5: commit** "connectomed: daemon, IPC, connectomectl".

### Task 4: connectome-ffi (C ABI)

**Files:**
- Create: `crates/connectome-ffi/Cargo.toml`, `src/lib.rs`, `include/connectome.h` (hand-written v1)
- Test: `tests/ffi_smoke.rs` (Rust-level: call the exported fns as regular fns)

**Interfaces:**
- Consumes: node crate.
- Produces (extern "C", catch_unwind everywhere — **Review Focus 4**):
  - `ctm_node_new(config_json: *const c_char) -> *mut NodeHandle` / `ctm_node_free(*mut NodeHandle)`
  - `ctm_node_poll(handle) -> *mut EventList` / `ctm_event_list_len/free/next_*(...)` (polling model, no callbacks in v1)
  - `ctm_node_publish(handle, topic_str, payload_ptr, payload_len)`
  - `ctm_last_error() -> *const c_char` (thread-local error slot).
- `#[no_mangle] pub extern "C"` only; all types opaque; strings `(ptr,len)` in, NUL-terminated out.

- [x] **Step 1: failing Rust test** — node_new with a temp profile, publish, poll returns TopicEvent, free; panic-injection config (bad JSON) returns null + last_error set, no panic.
- [x] **Step 2: red**; **Step 3: implement** + header; **Step 4: green + `cargo build -p connectome-ffi` produces cdylib**; **Step 5: commit** "ffi: C ABI (polling model, catch_unwind, error slot)".

### Task 5: Final gates + README (v1 closure)

**Files:** README (run instructions), full suite.

- [x] **Step 1:** `cargo test` (~115 expected), leaf no_std gates, clippy --all-targets -D warnings, fmt.
- [x] **Step 2:** README: daemon quick start (config.toml example, connectomectl session).
- [x] **Step 3:** commit "plan 5 complete: v1 closed — node/daemon/ffi green under all gates".

## Out of this plan (v1 boundary, recorded)

WebTransport binding (post-v1 feature); MCU port (no_std-readiness already gated); blob RPC service; session resumption; TURN; ACP; bootstrap UX polish. Spec §6.1's shared-endpoint resolver note documented as the v1 trade in Task 2.
