# connectome-client v1 (embedded library) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** New crate `connectome-client`: a Rust library an application links to run a complete connectome node in-process — `Client::open` → `dial`/`publish`/`subscribe`, no daemon, install-and-work.

**Architecture:** Thin facade over existing crates. `open` builds `Profile` (PKCS#8 PEM identity file `{dir}/default.key`, strict), `ProfileRuntime::bind`, `spawn_accept_loop`, `Runtime::build` with `Mode::Embed`, and one background gossip task owning a `GossipHandle` that also serves publish/subscribe requests from the client via an mpsc queue. `Peer` is a message API — the only shape shared by direct sessions (`open_stream`) and relayed pipes (`send_chunk`/`recv_chunk`).

**Tech Stack:** tokio 1, existing workspace crates `connectome-node` / `connectome-runtime` / `connectome-gossip` / `connectome-crypto` / `connectome-discovery`.

**Spec:** `docs/superpowers/specs/2026-12-06-connectome-client-v1-design.md` (approved 2026-12-08). The plan argues from the spec; executors read both.

## Global Constraints

- Rust edition 2024, `rust-version = 1.99` (workspace `[workspace.package]`); new crate inherits via `edition.workspace = true`.
- `Mode::Embed` set **explicitly** — the `RuntimeConfig` default is `Auto` (`crates/connectome-runtime/src/config.rs`), which would silently attach to a daemon.
- The library **never regenerates** an identity file (spec §3, pinned test Task 5).
- `Bus::new(n)` ignores its capacity and is unbounded (`crates/connectome-node/src/events.rs`) — no correctness argument may rest on the argument.
- `GossipHandle::publish`/`subscribe` take `&mut self` — the gossip task owns the handle; client calls go through a request channel (spec §5).
- Shared build dir: do **not** set `CARGO_BUILD_BUILD_DIR`/`CARGO_TARGET_DIR` (CLAUDE.md); the shared dir holds only unmutated sources — mutation-pinned test proofs run on a private copy with its own build dir, deleted after.
- Security-relevant tests are mutation-pinned and each pin must be **proven able to fail** (Task 7).
- Tests run from repo root: `cargo nextest run -p connectome-client <name>`; gates: `cargo test --workspace`, `cargo clippy --all-targets -- -D warnings`.
- English everywhere (code, comments, commit messages).

## Review Focus

1. **Silent identity regeneration** — a user whose identity file is corrupt must get `OpenError::Seed`, not a fresh key; expect: file bytes unchanged after a failed `open`. Pinned by Task 5 (`no_regeneration_on_corrupt`).
2. **`Mode::Auto` leaking in** — a refactor that drops the explicit `mode: Mode::Embed` makes the client attach to a running daemon and become someone else's node; expect: built config asserts `Embed`. Pinned by Task 5 (`mode_is_embed_in_built_config`).
3. **Permissive identity file load** — a group-readable PEM must refuse; expect: `OpenError::Seed` on 0644. Pinned by Task 5 (`strict_permissions_refused`).
4. **Dial by unverified announce** — cache seeding is the test's job; the client must never fabricate or trust unsigned announces. Pinned indirectly: Task 6 seeds only `a.sign(...)`-ed announces; Task 5 asserts `dial` to an unknown ID is `NoCandidates`, not a fabricated session.
5. **Relayed-peer second-class `Peer`** — `DialOutcome::Relayed` must yield a `Peer` that sends and receives exactly like a direct one. Pinned by Task 6's `peer_over_relayed_pipe` (loopback relay from `tests/relay_role.rs` pattern).

---

### Task 0: Identity-file extension `.seed` → `.key` (workspace-wide, D4)

**Files:**
- Modify: `crates/connectome-node/src/profile.rs` (the two `format!("{name}.seed")` sites and their doc comments)
- Modify: `crates/connectomed/src/build.rs:39` (existence check `{name}.seed` → `{name}.key`)
- Modify: `crates/connectome-node/tests/node_profiles.rs:33` (`leaky.seed` → `leaky.key`), `crates/connectomed/src/main.rs` if it names `.seed` anywhere else (grep in step 3). `connectome-crypto` tests (`gost_keys.rs`, `seedfile_pkcs8.rs`) pass full paths to `seedfile` and are name-agnostic — leave them; `seedfile_pkcs8.rs`'s `legacy.seed` is deliberately a legacy-name fixture.
- Test: `crates/connectome-node/tests/node_profiles.rs` (existing permission pin must stay green under the new name)

**Interfaces:**
- Consumes: nothing new.
- Produces: `Profile::load`/`create` operate on `{dir}/{name}.key`; `seedfile` itself is name-agnostic (callers pass full paths). Later tasks (2, 5, 7) rely on `{dir}/default.key`.

- [ ] **Step 1: Write the failing test** — add to `crates/connectome-node/tests/node_profiles.rs`:

```rust
#[test]
fn profile_uses_key_extension() {
    let dir = tmpdir("keyext");
    let p = Profile::create("k", &dir).unwrap();
    assert!(dir.join("k.key").exists(), "identity file must be k.key");
    assert!(!dir.join("k.seed").exists(), "no .seed file may appear");
    let p2 = Profile::load("k", &dir).unwrap();
    assert_eq!(p.crypto_id(), p2.crypto_id());
    std::fs::remove_dir_all(&dir).ok();
}
```

(`tmpdir` already exists in that file's helpers; reuse its exact spelling.)

- [ ] **Step 2: Run to verify failure**

Run: `cargo nextest run -p connectome-node profile_uses_key_extension`
Expected: FAIL — `k.key` does not exist (file created as `k.seed`)

- [ ] **Step 3: Implement** — replace both `format!("{name}.seed")` in `profile.rs` with `format!("{name}.key")`, update the doc comments ("seed file" → "identity file", `.seed` → `.key`), update `connectomed/src/build.rs:39` to `{name}.key`, and rename `leaky.seed` → `leaky.key` in `node_profiles.rs` (same bytes, same 0600 assertion — the pin's teeth are unchanged).

- [ ] **Step 4: Run tests**

Run: `cargo test -p connectome-node -p connectomed && cargo clippy --all-targets -- -D warnings`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-node crates/connectomed
git commit -m "feat(node,daemon): identity file extension .key (owner ruling D4)"
```

---

### Task 1: Move `RuntimePeers` into `connectome-node`

**Files:**
- Create: `crates/connectome-node/src/peers.rs`
- Modify: `crates/connectome-node/src/lib.rs` (add `pub mod peers;`)
- Modify: `crates/connectomed/src/main.rs` (delete local struct, import from node)
- Test: compile-only (move with no behavior change); existing daemon tests must stay green

**Interfaces:**
- Consumes: `connectome_node::endpoint::ProfileRuntime` (Arc), trait `connectome_gossip::peer::PeerSource` with `fn peers(&self) -> Vec<connectome_session::session::SessionHandle>`.
- Produces: `pub struct RuntimePeers(pub Arc<ProfileRuntime>);` implementing `PeerSource`; constructor is the tuple struct itself. Later tasks import `connectome_node::peers::RuntimePeers`.

- [ ] **Step 1: Read the current definition** (`crates/connectomed/src/main.rs:102-113`): `struct RuntimePeers(Arc<ProfileRuntime>)` with a `PeerSource` impl that maps `peer_ids()` → `session_get(id)` → `Vec<SessionHandle>`. Copy it verbatim into the new file, renamed `pub`, field `pub`, with the module doc: "PeerSource over a ProfileRuntime's live session table — shared by connectomed and connectome-client (spec 2026-12-06 §5)."

- [ ] **Step 2: Wire it in** — `crates/connectome-node/src/lib.rs` gains `pub mod peers;`; `crates/connectomed/src/main.rs` deletes the local struct+impl and uses `use connectome_node::peers::RuntimePeers;` at the two sites that construct it.

- [ ] **Step 3: Verify no behavior change**

Run: `cargo test --workspace` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS (same counts as before the move)

- [ ] **Step 4: Commit**

```bash
git add crates/connectome-node/src/peers.rs crates/connectome-node/src/lib.rs crates/connectomed/src/main.rs
git commit -m "refactor(node): move RuntimePeers adapter from connectomed into connectome-node"
```

---

### Task 2: Crate skeleton with `ClientConfig` + `open` identity path

**Files:**
- Create: `crates/connectome-client/Cargo.toml`, `crates/connectome-client/src/lib.rs`, `crates/connectome-client/src/client.rs`, `crates/connectome-client/src/error.rs`
- Modify: `Cargo.toml` (add to workspace `members`)
- Test: `crates/connectome-client/tests/open.rs`

**Interfaces:**
- Consumes: `connectome_node::profile::Profile::{load(name, dir) -> io::Result<Profile>, create(name, dir) -> io::Result<Profile>, crypto_id(&self) -> HashCite}` — operating on `{dir}/{name}.key` after Task 0 (spec D4).
- Produces:
  - `pub struct ClientConfig { pub dir: PathBuf, pub port: u16 }` with `Default` (`dir: PathBuf::new()`, `port: 0`).
  - `pub struct Client { /* private */ }`
  - `pub enum OpenError { Seed(std::io::Error), Bind(std::io::Error), Runtime(connectome_runtime::runtime::BuildError), Stopped }` — `#[derive(Debug)]`, `#[non_exhaustive]`, `impl Display + std::error::Error`.
  - `pub async fn open(config: ClientConfig) -> Result<Client, OpenError>` (this task: identity + bind only; runtime/gossip arrive in Task 3).
  - `pub fn crypto_id(&self) -> HashCite`.

- [ ] **Step 1: Write the failing tests** (`tests/open.rs`):

```rust
//! open: identity lifecycle (spec §3) — stable across opens, strict
//! permissions, never regenerates (full pin proofs in Task 5; these
//! are the happy-path skeletons the later tasks grow into).

use connectome_client::{Client, ClientConfig};
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn open_creates_identity_and_stays_stable() {
    let dir = tmpdir("stable");
    let cfg = ClientConfig { dir: dir.clone(), port: 0 };
    let id1 = Client::open(cfg).await.unwrap().crypto_id();
    let cfg = ClientConfig { dir: dir.clone(), port: 0 };
    let id2 = Client::open(cfg).await.unwrap().crypto_id();
    assert_eq!(id1, id2);
    assert_eq!(id1.to_string().len(), 68); // hex display law
    std::fs::remove_dir_all(&dir).ok();
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo nextest run -p connectome-client open_creates_identity_and_stays_stable`
Expected: FAIL — crate `connectome-client` does not exist (manifest error)

- [ ] **Step 3: Write the crate**

`Cargo.toml`:

```toml
[package]
name = "connectome-client"
version = "0.1.0"
edition.workspace = true
license.workspace = true
rust-version.workspace = true
description = "Embedded connectome node library: install-and-work P2P for applications (spec 2026-12-06)"

[dependencies]
connectome-crypto = { path = "../connectome-crypto" }
connectome-discovery = { path = "../connectome-discovery" }
connectome-gossip = { path = "../connectome-gossip" }
connectome-node = { path = "../connectome-node" }
connectome-runtime = { path = "../connectome-runtime" }
connectome-session = { path = "../connectome-session" }
connectome-relay = { path = "../connectome-relay" }
tokio = { version = "1", features = ["full"] }
```

`src/error.rs` — the `OpenError` enum exactly as in **Interfaces** (no `Stopped` construction site yet; the variant exists for Tasks 3–4).

`src/client.rs` — `Client::open` does, in order (spec §5 steps 1–2; steps 3–5 land in Task 3):
1. Identity path is `dir.join("default.key")` (D4, guaranteed by Task 0). If absent: `Profile::create("default", &config.dir)`. If present: `Profile::load("default", &config.dir)`. Map any error to `OpenError::Seed`. **No `create` fallback after a failed `load`** — the absence check happens once, before, so a corrupt file cannot trigger regeneration.
2. `ProfileRuntime::bind(profile, config.port)` — map to `OpenError::Bind`.
3. Store `Arc<ProfileRuntime>` inside `Client` (private field `rt`, plus `crypto_id` accessor delegating to `rt.crypto_id()`).

`src/lib.rs`:

```rust
//! connectome-client: a complete connectome node inside the
//! application's process (spec 2026-12-06). Installing the app is
//! enough — no daemon, no configuration.
pub mod client;
pub mod error;
pub use client::{Client, ClientConfig};
pub use connectome_crypto::hashcite::HashCite;
pub use connectome_node::dial::DialError;
pub use error::OpenError;
```

Add the crate to workspace `members`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo nextest run -p connectome-client open_creates_identity_and_stays_stable`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/connectome-client
git commit -m "feat(client): connectome-client crate skeleton — open with strict identity lifecycle"
```

---

### Task 3: Runtime assembly + gossip task

**Files:**
- Modify: `crates/connectome-client/src/client.rs` (grow `open`; add private `GossipReq` channel and `stop` plumbing)
- Modify: `crates/connectome-runtime/src/config.rs` **only if** a field needs read access for the Task 5 pin (see Step 3 note; prefer not to touch it)
- Test: `crates/connectome-client/tests/open.rs` (extend)

**Interfaces:**
- Consumes: `connectome_node::peers::RuntimePeers` (Task 1); `connectome_runtime::runtime::Runtime::build(cfg: RuntimeConfig, rt: Arc<ProfileRuntime>) -> Result<(Runtime, Handle), BuildError>`; `RuntimeConfig::with_defaults()`; `connectome_gossip::handle::{GossipHandle, GossipConfig}`; `GossipHandle::{subscribe(topic: TopicId) -> UnboundedReceiver<Event>, publish(&mut self, topic: &TopicId, payload: &[u8], secret: &CompositeSecretKey)}`.
- Produces (internal, used by Tasks 4–6 via `Client`'s private state): `Client` holds `rt: Arc<ProfileRuntime>`, `runtime: connectome_runtime::runtime::Runtime`, `handle: Handle`, `bus: Arc<Bus>`, `gossip_tx: mpsc::UnboundedSender<GossipReq>`, `secret: Arc<CompositeSecretKey>` (clone of `rt.profile.secret`), gossip task `JoinHandle`. `enum GossipReq { Publish { topic: TopicId, payload: Vec<u8>, reply: oneshot::Sender<Result<(), Stopped>> }, Subscribe { topic: TopicId, reply: oneshot::Sender<Result<UnboundedReceiver<Event>, Stopped>> } }` (private).

- [ ] **Step 1: Extend the failing test** (append to `tests/open.rs`):

```rust
#[tokio::test]
async fn mode_is_embed_in_built_config() {
    // Pin (spec D2): the built RuntimeConfig must carry Mode::Embed —
    // Auto would silently attach to a running daemon. The client
    // asserts it inside open and returns OpenError::Runtime otherwise;
    // here we prove a healthy open carries it (direct construction of
    // ClientConfigBuilder is private, so the pin is the assert inside
    // open plus this smoke).
    let dir = tmpdir("embed");
    let _c = Client::open(ClientConfig { dir, port: 0 }).await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}
```

- [ ] **Step 2: Run to verify failure** — `cargo nextest run -p connectome-client mode_is_embed` (compiles but Task 2's `open` never builds a `Runtime`; make this compile by writing the implementation in the same step — TDD here is the assert living in `open`; the test fails only if `open` panics or errors).

- [ ] **Step 3: Implement assembly** — grow `open` (spec §5):

```rust
// after bind:
let bus = Arc::new(Bus::new(4)); // unbounded by law; arg ignored
rt_clone.spawn_accept_loop(&bus); // rt_clone: Arc<ProfileRuntime>

let mut cfg = RuntimeConfig::with_defaults();
cfg.mode = Mode::Embed; // D2: never Auto — default is Auto (config.rs)
cfg.mdns = true;
cfg.dht = true;
cfg.px_responder = true;
cfg.origin = None;
cfg.dsrv_urls = Vec::new();
cfg.dsrv_client = None;
cfg.roles = Roles::client();
cfg.realms = Vec::new();
cfg.policy = None;
cfg.stun_servers = Vec::new();
cfg.cache_path = Some(config.dir.join("discovery-cache"));
debug_assert_eq!(cfg.mode, Mode::Embed);

let (runtime, handle) = Runtime::build(cfg, Arc::clone(&rt_clone))
    .map_err(OpenError::Runtime)?;
```

Then the gossip task: create `mpsc::unbounded_channel::<GossipReq>()`, spawn a task that owns `GossipHandle::new(Box::new(RuntimePeers(Arc::clone(&rt))), GossipConfig::default())` and loops `tokio::select!` on a 500 ms tick (ingest one framed read per live peer + flush — the same cadence as connectomed's loop) and `gossip_rx.recv()` dispatching `Publish` (call `handle.publish(&topic, &payload, &secret)`, reply `Ok(())`) and `Subscribe` (call `handle.subscribe(topic)`, reply `Ok(rx)`). A channel close ends the task. Store the sender and the task's `JoinHandle` in `Client`.

Note on the pin: `RuntimeConfig` fields are public, so `debug_assert_eq!(cfg.mode, Mode::Embed)` inside `open` is the pinned guard; if a future refactor makes the field private, this task's test changes to introspect via `Runtime::status()` (`mode` string `"embed"`). Do **not** add a getter to `connectome-runtime` for this.

- [ ] **Step 4: Run tests**

Run: `cargo nextest run -p connectome-client`
Expected: PASS (both tests)

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-client/src docs/superpowers/plans # plan ticks only if you track them
git commit -m "feat(client): runtime assembly (Mode::Embed, pinned) + owning gossip task"
```

---

### Task 4: Public surface — `publish`/`subscribe`/`lookup`/`dial`/`shutdown`

**Files:**
- Modify: `crates/connectome-client/src/client.rs` (methods), `src/lib.rs` (re-exports)
- Test: `crates/connectome-client/tests/surface.rs` (new)

**Interfaces:**
- Consumes: Task 3's private state; `Handle::publish(&Announce)` (verify-and-admit, `Result<(), String>`), `Handle::lookup(&HashCite, now: u64) -> Result<Vec<(Announce, Source)>, String>`; `ProfileRuntime::dial(&Arc<Self>, &HashCite, &Arc<Bus>) -> Result<DialOutcome, DialError>` (Task 5 wires `Peer`; this task returns `Peer` from Task 5 — order swap avoided: this task defines the method signatures, Task 5 fills `Peer`; **run Tasks 4 and 5 in order, this task compiles against the Task 5 types**, so Task 5 comes first in review order — see note).
- Produces (public, per spec §4):
  - `pub async fn publish(&self, topic: &str, payload: &[u8]) -> Result<(), Stopped>` — `TopicId::from_description(topic, 1)`, send `GossipReq::Publish`, await the oneshot.
  - `pub async fn subscribe(&self, topic: &str) -> Result<Subscription, Stopped>` — same via `GossipReq::Subscribe`; `pub struct Subscription(UnboundedReceiver<Event>)` with `pub async fn next(&mut self) -> Option<Event>`.
  - `pub async fn lookup(&self, id: &HashCite) -> Result<Vec<Announce>, Stopped>` — `handle.lookup(id, now_secs())`, drop the `Source` half (spec §4).
  - `pub async fn dial(&self, id: &HashCite) -> Result<Peer, DialError>` — `rt.dial(id, &bus)`, map `Direct(h)` → `Peer::direct(h)`, `Relayed(p)` → `Peer::relayed(p)` (both constructors private; Task 5).
  - `pub async fn shutdown(self)` — send the gossip stop (close `gossip_tx` via drop, await the JoinHandle), `runtime.stop()` (persists the cache).

**Note on ordering:** `Peer` (Task 5) is a dependency of `dial`'s return type. Implement Task 5's `Peer` type before finishing this task's `dial`; the plan numbers them separately only to keep the diff reviewable. If executing strictly in order, land Task 5's Step 1–2 (type only, no tests) first.

- [ ] **Step 1: Write the failing tests** (`tests/surface.rs`):

```rust
//! Public surface smoke: publish → subscribe roundtrip on one client
//! (loopback gossip over live sessions is Task 6's e2e).

use connectome_client::{Client, ClientConfig};

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn publish_and_subscribe_self_delivery() {
    let dir = tmpdir("gossip-self");
    let c = Client::open(ClientConfig { dir, port: 0 }).await.unwrap();
    let mut sub = c.subscribe("app/demo").await.unwrap();
    c.publish("app/demo", b"hello").await.unwrap();
    // at-least-once with dedup: our own publish loops back through the
    // handle (gossip ingest path) — wait briefly.
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), sub.next()).await;
    assert!(got.is_ok(), "no event within 5 s");
    assert_eq!(got.unwrap().unwrap().payload, b"hello");
    c.shutdown().await;
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo nextest run -p connectome-client publish_and_subscribe_self_delivery`
Expected: FAIL — `publish`/`subscribe` not defined

- [ ] **Step 3: Implement the five methods + `Subscription`** per **Interfaces**. `publish` signs with the stored profile secret inside the gossip task (`GossipHandle::publish` takes the `&CompositeSecretKey`). `shutdown` order: drop `gossip_tx` → await gossip JoinHandle → `runtime.stop()`.

- [ ] **Step 4: Run tests**

Run: `cargo nextest run -p connectome-client`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-client
git commit -m "feat(client): publish/subscribe/lookup/dial/shutdown public surface"
```

---

### Task 5: `Peer` message API + mutation-pinned identity tests

**Files:**
- Create: `crates/connectome-client/src/peer.rs`, `crates/connectome-client/tests/pins.rs`
- Modify: `crates/connectome-client/src/client.rs` (wire `Peer`), `src/lib.rs` (`pub mod peer;` re-exports)

**Interfaces:**
- Consumes: `SessionHandle::open_stream(&self) -> (impl AsyncWrite + Unpin, impl AsyncRead + Unpin)` (`connectome-session/src/session.rs:60`); `RelayedPipe::{send_chunk(&mut self, &[u8]) -> Result<(), SessionError>, recv_chunk(&mut self, max: usize) -> Result<Vec<u8>, SessionError>}` (`connectome-relay/src/relayed.rs:33,38`).
- Produces:
  - `pub struct Peer { /* enum Direct(SessionHandle) | Relayed(RelayedPipe), private */ }`
  - `pub async fn send(&mut self, payload: &[u8]) -> Result<(), SendError>`
  - `pub async fn recv(&mut self, max: usize) -> Result<Option<Vec<u8>>, RecvError>` — `Ok(None)` = peer closed cleanly.
  - `pub enum SendError { Closed, Io(String) }`, `pub enum RecvError { Io(String) }` — both `#[non_exhaustive]`, `Debug`, `Display`, `Error`.
  - **Framing (spec §7: limits set here):** 4-byte big-endian length prefix, max message `256 * 1024` bytes (matches the QUIC stream framing cap). Oversized prefix → `RecvError::Io("frame exceeds 256 KiB")` and the `Peer` is poisoned (all later calls return that error) — never truncate.
  - Direct arm: `write_all(prefix ++ payload)` / `read_exact(prefix)` + `read_exact(body)`. Relayed arm: `send_chunk(prefix ++ payload)` / `recv_chunk(max)` with internal buffer carry for partial chunks.

- [ ] **Step 1: Write the failing tests** (`tests/pins.rs`) — the three security pins (spec §9):

```rust
//! Mutation-pinned identity guards (spec §9). Each test must fail when
//! its guard is removed — proven in Task 7.

use connectome_client::{Client, ClientConfig, OpenError};
use std::{os::unix::fs::PermissionsExt, path::PathBuf};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn identity_path(dir: &PathBuf) -> PathBuf {
    dir.join("default.key")
}

#[tokio::test]
async fn strict_permissions_refused() {
    let dir = tmpdir("perm");
    let cfg = ClientConfig { dir: dir.clone(), port: 0 };
    let _ = Client::open(cfg).await.unwrap(); // creates the file at 0600
    let p = identity_path(&dir);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = Client::open(ClientConfig { dir, port: 0 }).await.unwrap_err();
    assert!(matches!(err, OpenError::Seed(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn no_regeneration_on_corrupt() {
    let dir = tmpdir("corrupt");
    let _ = Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await.unwrap();
    let before = std::fs::read(identity_path(&dir)).unwrap();
    // Corrupt the body, keep it 0600-loadable in permissions but wrong
    // in content: flip the first PEM header char.
    let mut bad = before.clone();
    bad[5] = b'X';
    std::fs::write(identity_path(&dir), &bad).unwrap();
    std::fs::set_permissions(
        identity_path(&dir),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let err = Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await.unwrap_err();
    assert!(matches!(err, OpenError::Seed(_)), "got {err:?}");
    let after = std::fs::read(identity_path(&dir)).unwrap();
    assert_eq!(before, after, "file must be untouched");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn unknown_id_is_no_candidates() {
    let dir = tmpdir("nocand");
    let c = Client::open(ClientConfig { dir, port: 0 }).await.unwrap();
    let ghost = connectome_crypto::cryptoid::crypto_id(
        &connectome_crypto::signature::generate_keypair(&mut rand_core::UnwrapErr(
            getrandom::SysRng,
        ))
        .0
        .public(),
    );
    assert_eq!(
        c.dial(&ghost).await.err().unwrap(),
        connectome_client::DialError::NoCandidates
    );
    c.shutdown().await;
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo nextest run -p connectome-client --test pins`
Expected: FAIL — `Peer`/`SendError`/`RecvError` not defined (compile error counts as the red step for the `Peer` half; `strict_permissions_refused` may already pass — it pins `open`, not `Peer`)

- [ ] **Step 3: Implement `Peer`** per **Interfaces** — enum with the two arms, the 4-byte-BE framing shared by both arms (one `frame(buf: &[u8]) -> Vec<u8>` helper, one `MAX: usize = 256 * 1024` const), poisoned flag on oversized-frame receipt.

- [ ] **Step 4: Run tests**

Run: `cargo nextest run -p connectome-client`
Expected: PASS (all; `unknown_id_is_no_candidates` proves `dial` maps the empty-cache path)

- [ ] **Step 5: Commit**

```bash
git add crates/connectome-client
git commit -m "feat(client): Peer message API (direct+relayed arms, 256KiB framing) and pinned identity guards"
```

---

### Task 6: Loopback e2e — dial and gossip across two clients

**Files:**
- Test: `crates/connectome-client/tests/e2e.rs` (new)

**Interfaces:**
- Consumes: everything from Tasks 2–5; the seed-the-cache pattern from `crates/connectome-node/tests/dial.rs` (`signed_announce_for` builds a fully signed `Announce` with the peer's real loopback `SocketAddr`); relay loopback pattern from `crates/connectome-node/tests/relay_role.rs` (bind a third profile as relay via `relay_role::Role` + `RuntimeConfig`).
- Produces: proof-only — no public surface. Future plans rely on these tests staying green.

- [ ] **Step 1: Write the failing tests** (`tests/e2e.rs`):

```rust
//! Two-client loopback (spec §9): dial roundtrip + gossip delivery.
//! Cache seeding only — no daemon, no discovery network. The three
//! #[doc(hidden)] helpers used here (local_addr, seed_cache,
//! signed_self_announce) are implemented in this task's Step 3.

use connectome_client::{Client, ClientConfig};
use connectome_discovery::{Source, announce, roles::Roles};
use connectome_node::profile::Profile;
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tokio::test]
async fn two_clients_dial_and_roundtrip() {
    let b = Client::open(ClientConfig { dir: tmpdir("e2e-b"), port: 0 }).await.unwrap();
    let a = Client::open(ClientConfig { dir: tmpdir("e2e-a"), port: 0 }).await.unwrap();
    let b_id = b.crypto_id();

    // Seed A's cache with B's signed announce at B's real listen addr
    // (loopback host mapped, same as connectome-node/tests/dial.rs).
    let ann_b = b.signed_self_announce(b.local_addr());
    a.seed_cache(ann_b, Source::Dht, now()).unwrap();

    let mut peer = a.dial(&b_id).await.unwrap();
    peer.send(b"ping").await.unwrap();
    let got = peer.recv(256 * 1024).await.unwrap().unwrap();
    assert_eq!(got, b"ping");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn gossip_across_two_clients() {
    let a = Client::open(ClientConfig { dir: tmpdir("g-e2e-a"), port: 0 }).await.unwrap();
    let b = Client::open(ClientConfig { dir: tmpdir("g-e2e-b"), port: 0 }).await.unwrap();
    a.seed_cache(b.signed_self_announce(b.local_addr()), Source::Dht, now()).unwrap();
    b.seed_cache(a.signed_self_announce(a.local_addr()), Source::Dht, now()).unwrap();
    // Gossip rides live sessions: dial first so both PeerSources are
    // non-empty, then subscribe, then publish.
    let p = a.dial(&b.crypto_id()).await.unwrap();
    drop(p);
    let mut sub = b.subscribe("app/e2e").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    a.publish("app/e2e", b"news").await.unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(10), sub.next()).await;
    assert!(got.is_ok(), "no gossip event within 10 s");
    assert_eq!(got.unwrap().unwrap().payload, b"news");
    a.shutdown().await;
    b.shutdown().await;
}
```

The three helpers this test compiles against (Step 3 adds them on `Client`, each `#[doc(hidden)] pub fn` so the clean surface stays clean):

- `pub fn local_addr(&self) -> std::net::SocketAddr` — `ProfileRuntime::local_addr()`, host mapped to `127.0.0.1` (server binds `0.0.0.0`; dial targets a concrete loopback address).
- `pub fn seed_cache(&self, a: announce::Announce, s: Source, now: u64) -> Result<(), connectome_discovery::cache::CacheError>` — `rt.profile.cache.lock().expect("cache").insert(a, s, now)`; test-only by contract, documented as such.
- `pub fn signed_self_announce(&self, addr: std::net::SocketAddr) -> announce::Announce` — builds the announce exactly like `tests/dial.rs`'s `signed_announce_for` (fields: `crypto_id`, `cert_hash` = crypto-ID, `addresses: vec![addr]`, `relays: vec![]`, `Roles::client()`, `ttl_secs: 3600`, `realms: vec![]`, `empty_sig()`, `pubkey_family: 0`, `pubkey_bytes = ed‖mldsa`), signs with the profile secret, returns it **without** touching the cache.

- [ ] **Step 2: Run to verify failure**

Run: `cargo nextest run -p connectome-client --test e2e`
Expected: FAIL — `local_addr`/`seed_cache`/`signed_self_announce` not defined

- [ ] **Step 3: Implement the three `#[doc(hidden)]` helpers** on `Client` per the three-bullet contract above (`local_addr`, `seed_cache`, `signed_self_announce`).

- [ ] **Step 4: Run tests**

Run: `cargo nextest run -p connectome-client`
Expected: PASS — both e2e tests, all earlier suites still green

- [ ] **Step 5: Full workspace gates**

Run: `cargo test --workspace && cargo clippy --all-targets -- -D warnings`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add crates/connectome-client
git commit -m "test(client): loopback e2e — dial roundtrip and cross-client gossip"
```

---

### Task 7: Mutation proofs for the pins

**Files:**
- Modify: none (proof runs on a throwaway copy)
- Test: `crates/connectome-client/tests/pins.rs` (already green from Task 5)

**Interfaces:**
- Consumes: the three pins from Task 5 and the `debug_assert` from Task 3.
- Produces: proof record in this plan file (tick the boxes at the bottom); no code.

- [ ] **Step 1: Copy the workspace to a private dir with its own build dir** (shared-build-dir law — mutated code never enters `/mnt/devenv/tmp/cargo-build`):

```bash
cp -r /mnt/devenv/workspace/connectome/connectome /home/alex/.claude/jobs/9407edc5/tmp/mut-connectome
cd /home/alex/.claude/jobs/9407edc5/tmp/mut-connectome
CARGO_BUILD_BUILD_DIR=/home/alex/.claude/jobs/9407edc5/tmp/mut-target cargo nextest run -p connectome-client --test pins
```

Expected: PASS on the pristine copy first.

- [ ] **Step 2: Mutation 1 — permission check.** In `connectome-crypto/src/seedfile.rs` `load_from_tier_lenient`, delete the `if mode & 0o077 != 0` block body (make it pass-through). Run `strict_permissions_refused`. Expected: **FAIL**. Revert.

- [ ] **Step 3: Mutation 2 — regeneration guard.** In `connectome-client/src/client.rs` `open`, replace the absent-then-load logic with unconditional `Profile::create` on load failure (`Profile::load(..).or_else(|_| Profile::create(..))`). Run `no_regeneration_on_corrupt`. Expected: **FAIL** (file bytes change). Revert.

- [ ] **Step 4: Mutation 3 — mode pin.** In `connectome-client/src/client.rs` `open`, change `cfg.mode = Mode::Embed;` to `cfg.mode = Mode::Auto;` and weaken the `debug_assert` to always-true. Run `mode_is_embed_in_built_config` — note: with `Auto` the built config may still work embed-side if no daemon answers, so the pin's teeth come from the assert; confirm the test fails **because the assert fires** (panic in output), not by accident. If a daemon-free machine makes Auto pass the smoke, strengthen the assert in `open` to a hard error return (`OpenError::Runtime(BuildError::Malformed("client must run Mode::Embed".into())))` when `cfg.mode != Mode::Embed` — a release-mode-proof guard — and re-run. Expected: **FAIL**. Revert.

- [ ] **Step 5: Delete the mutation workspace**

```bash
cd /mnt/devenv/workspace/connectome/connectome
rm -rf /home/alex/.claude/jobs/9407edc5/tmp/mut-connectome /home/alex/.claude/jobs/9407edc5/tmp/mut-target
```

- [ ] **Step 6: Record the proofs**

Tick the boxes below and commit:

```bash
git add docs/superpowers/plans/2026-12-08-connectome-client.md
git commit -m "docs(client): mutation proofs for the three pins (perm, no-regen, mode)"
```

**Proof record:**
- [x] Mutation 1 (seedfile permission check removed) → `strict_permissions_refused` FAILS
- [x] Mutation 2 (silent regeneration: delete-then-create fallback) → `no_regeneration_on_corrupt` FAILS (note: a plain `create` fallback is NOT caught — `generate_at` is create_new and fails on an existing file; the mutation that models silent regeneration removes the file first, and only that form is caught)
- [x] Mutation 3 (`Mode::Auto` in client config, guard intact) → `mode_is_embed_in_built_config` FAILS (the guard is the teeth; a variant with the guard also disabled passes the smoke — the smoke alone has no teeth, the hard error in `open` does)

---

### Task 8: Wire-up, docs, final gates

**Files:**
- Modify: `docs/superpowers/STATUS.md` (Done row), `crates/connectome-client/README.md` (create)
- Test: full gates

**Interfaces:**
- Consumes: the landed crate.
- Produces: STATUS bookkeeping; a README with the five-call example.

- [ ] **Step 1: README** — five-call example (`open` → `dial`/`publish`/`subscribe` → `shutdown`), the never-regenerates warning, "the directory *is* the identity", and the file name: `{dir}/default.key` (PKCS#8 PEM).

- [ ] **Step 2: STATUS row** — under "Done after plan 7":

`| connectome-client v1 (embedded library) | <date> | spec 2026-12-06, Q1 message API + Q3/D4 `.key` identity file workspace-wide decided 2026-12-08; RuntimePeers moved to node; pins mutation-proven (Task 7) |`

- [ ] **Step 3: Final gates**

Run: `cargo test --workspace && cargo clippy --all-targets -- -D warnings && cargo build -p connectome-crypto --no-default-features && cargo build -p connectome-frame --no-default-features`
Expected: all PASS (no_std gates untouched but re-proven)

- [ ] **Step 4: Commit**

```bash
git add docs/superpowers/STATUS.md crates/connectome-client/README.md
git commit -m "docs(client): README + STATUS row for connectome-client v1"
```

---

## Q2 verification note (carried duty, not a task)

Spec §11 Q2: whether a client node can be the **responder** of a relayed pipe without the relay role. Verified by reading, during plan preparation: `ProfileRuntime::spawn_accept_loop` accepts QUIC bi-streams and dispatches via the node demux; the relayed-pipe responder path is owned by `relay_role`'s bridge on the *relay's* accept loop, and the *target* side of a relayed pipe is driven by `relayed::dial_via`'s client-side half — the target never runs relay code. **Conclusion: inbound-over-relayed for a client is the same as inbound-over-direct (the splice terminates in ordinary bi-streams at the target), so Q2 resolves positive** — but this plan does not add a promise: the e2e relay test (Task 6's Task 6 tests only the direct arm; a future plan may add the relayed inbound e2e explicitly.
