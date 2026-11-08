# Discovery runtime — implementation plan (connectome-runtime + connectome-dsrv)

> **Status: DONE** (2026-11-09). Commits: `1915866` dsrv pure core; `be4a3bc` h3 origin; `620745c` HTTP/1.1 origin; `1f4327b` DsrvClient; `b629c61` runtime skeleton; `f586189` publisher; `ab33485` mDNS+PX backends; `9a82871` FIND_NODE; `f4a6dd4` DHT overlay; `592c8fa` NAT driver; `6776c30` IPC + attach client; `97e5cde` connectomed thin shell; docs close in the plan-close commit. Ledger rulings live in the (now-deleted) SDD workspace; follow-ups in STATUS.md.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (controller-inline is the standing rule; no implementer subagents) to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Give discovery a life: `connectome-runtime` owns the publish/lookup cycle (mDNS, PX, DHT overlay, NAT driver, dsrv client, IPC attach), `connectome-dsrv` is the contract-first dsrv origin (pure core + h3 + HTTP/1.1 + hclient client), and connectomed becomes a thin shell over both.

**Architecture:** Two new crates layered over existing ones. `connectome-dsrv` holds the pure `handle_put`/`handle_get` contract core, an h3 origin server (default feature) and an HTTP/1.1 origin (feature), plus a thin `DsrvClient` over hclient (feature) — one conformance table runs against all of them. `connectome-runtime` wraps one `ProfileRuntime` (one trust domain): `Runtime::build(config) -> (Runtime, Handle)`, backends as tasks under one stop word, `Handle` in embed/attach/auto modes. connectomed deletes its ad-hoc mDNS/PX/announce wiring, gains the `[discovery]` config section, hosts the origin role, and serves `discovery.*` IPC methods.

**Tech Stack:** existing workspace crates (discovery codecs, node, session, NAT codec crates) + `h3 0.0.8` / `h3-quinn 0.0.10` on quinn 0.11 + hclient (path dep, owner's library, alpha.20 tree) + tokio + dcbor.

**Spec:** `docs/superpowers/specs/2026-11-08-discovery-runtime-design.md` (committed `08e239c`). The plan argues from the spec; executors read both. Conflicts resolve against the spec.

**Prerequisite (landed):** plans 1–7 + PeerDown/demote + mDNS local announce + NAT codec crates (`5505504`) + this spec (`08e239c`). Head: `08e239c`.

## Global Constraints

- English artifacts; chat with the owner in Russian. Controller-inline execution (standing ruling — no implementer subagents).
- **Commit only explicit paths.** The connectome worktree carries foreign uncommitted changes (`.gitignore`, `crates/connectome-discovery/src/mdns.rs`, older plan/spec docs). Never `git add -A` / `git add .`; every commit names its files.
- Shared cargo build dir (`~/.cargo/config.toml` → `/mnt/devenv/tmp/cargo-build-dir/`): never set `CARGO_TARGET_DIR`/`CARGO_BUILD_BUILD_DIR`. Mutation checks mutate the tree in place, run the one test, revert — never keep a mutated tree, never build a second checkout into the shared dir.
- TDD Iron Law: every production change has a failing test watched first. Mutation pins are proven able to fail: temporarily remove the guard, watch the pin fail, revert, watch it pass.
- quinn stays `0.11` workspace-wide (both repos resolve 0.11.12); rustls `0.23` with aws-lc-rs in connectome crates (session precedent). `h3 = "0.0.8"`, `h3-quinn = "0.0.10"` — the exact versions hclient-native already carries.
- hclient path dep form: `path = "../../../../hclient/crates/hclient"` from a crate under `connectome/crates/` (sibling layout `../hclient` is two levels up from the repo root). hclient is pre-release alpha.20 — the signatures in this plan were collected from that exact tree; if it drifted, rule and ledger, don't guess.
- connectome never depends on pds or meshveil. New crates live inside connectome; `connectome-dsrv` depends on `connectome-discovery` only (among connectome crates); `connectome-runtime` depends on discovery + node + session + dsrv (+ NAT codec crates + hclient stack).
- dsrv contract numbers (verbatim from spec §7): `MAX_RECORD_BYTES = 8 * 1024`; `Cache-Control` on 200 = `max-age=min(remaining_ttl, 300)`; on 404 = `max-age=30`; routes `PUT/GET /v1/kv/<hex68>` (hex68 = 68 lowercase hex chars — crypto-ID display form) and `GET /.well-known/dsrv`. Id-only keyspace: path key must equal the record's `crypto_id`. One record per key, last wins: newer `signed_at` overwrites, equal is a no-op (replay shape), older answers `409`.
- `REFRESH_DIVISOR = 2.1` → integer math `(ttl * 10) / 21`; not configurable. Publisher monotonicity: `signed_at = max(now, last_published + 1)`; `last_published` reads from the profile cache's own record (survives restarts via cache persistence).
- Family law: every discovery verb idempotent (0-RTT safe). Verify-before-store everywhere: dsrv origin, DHT STORE, IPC `discovery.publish`; dsrv client re-verifies on read ("trust no one").
- The origin's KV store is **not** the discovery cache — a dsrv origin is a stateless network service holding whatever publishers PUT; the runtime's cache is the trust domain's ranked view.
- Only `dial_failed` demotes cache entries; nothing else (NAT failures included) ever does.
- Officer/fixture rule: test identities come from `connectome_crypto::signature::generate_keypair`; a record's `crypto_id` derives from its pubkey (self-consistency) — never hand-synthesize an officer id.
- Edition 2024, `rust-version = 1.99`, clippy `-D warnings` on every touched crate, `cargo test --workspace` green at each task end; no_std gates (`cargo build -p connectome-crypto --no-default-features`, same for `connectome-frame`) stay green (this plan must not touch those crates).
- DHT transport tag `DHT_REQ = 0x44` on session bi-streams (PX uses `0x50`), then u32-BE-length-prefixed dCBOR body (the `px_wire` framing, made `pub`).

## Review Focus

Input classes the spec implies but no single task's happy-path test exercises — each pinned by the named test in its owning task:

1. **A record expires between origin serve and client use** (stale CDN answer, in-flight TTL) — a hostile/stale origin can hand back bytes that were valid yesterday; the client must judge freshness from the record, not the HTTP status. Pinned: `expired_in_flight_returns_none` (Task 4).
2. **An attach consumer meets a daemon that predates the discovery methods** (unknown method) — the reply is `{err: text}`; the attach client must surface it as an error value, never panic or misparse. Pinned: `attach_unknown_method_is_error_value` (Task 11).
3. **mDNS on a network without multicast** (CI containers) — quiet degradation: the mDNS source dies, the rest of the runtime lives, `status` reports it. Pinned: `mdns_unavailable_degrades_quietly` (Task 7).
4. **Malformed or forged bytes on IPC `discovery.publish`** — errors are values across the socket; the cache is untouched. Pinned: `ipc_publish_malformed_is_error_value` + `ipc_publish_forged_is_error_value` (Task 11).
5. **dsrv base URL edge forms** (trailing slash, missing scheme) — the client normalizes or refuses by name at first use; publish time is not a panic time. Pinned: `base_url_normalization` (Task 4) and the `[discovery] dsrv_urls` validation test (Task 12).

## File map

| File | Role |
|---|---|
| `crates/connectome-dsrv/` | **Create crate** — contract core, origin servers, client, conformance table |
| `crates/connectome-dsrv/src/contract.rs` | pure core: `Entry`, `Refusal`, `Store::{handle_put, handle_get}`, self-description |
| `crates/connectome-dsrv/src/origin.rs` | h3 origin (feature `h3`) + HTTP/1.1 origin (feature `http1`) |
| `crates/connectome-dsrv/src/client.rs` | `DsrvClient` over hclient (feature `client`) |
| `crates/connectome-dsrv/src/conformance.rs` | the one vector table (`run_table`) every pass runs |
| `crates/connectome-runtime/` | **Create crate** — Runtime/Handle, backends, publisher, attach |
| `crates/connectome-runtime/src/config.rs` | `RuntimeConfig`, `Mode`, `NatMode`, `DsrvOriginCfg` |
| `crates/connectome-runtime/src/runtime.rs` | `Runtime::build`, stop word, persistence, task liveness |
| `crates/connectome-runtime/src/publisher.rs` | own announce, refresh cycle, monotonicity, dsrv/DHT publish fan-out |
| `crates/connectome-runtime/src/backends/{mdns,px,dht,nat}.rs` | moved-in mDNS/PX + new DHT overlay + NAT driver |
| `crates/connectome-runtime/src/attach/{mod,transport}.rs` | IPC attach client; `ipc_transport.rs` moves here |
| `crates/connectome-discovery/src/dht.rs` | + `encode_find_node` / `serve_find_node` (verb family) |
| `crates/connectome-node/src/px_wire.rs` | `write_frame`/`read_frame` become `pub` (shared session-stream framing) |
| `crates/connectomed/src/config.rs` | `[discovery]` TOML section |
| `crates/connectomed/src/main.rs` | thin shell: `Runtime::build` per profile; ad-hoc tasks deleted |
| `crates/connectomed/src/ipc.rs` | `discovery.publish/lookup/status` methods |
| `crates/connectomed/src/lib.rs` | `ipc_transport` becomes a re-export shim of the moved module |
| `README.md`, `docs/superpowers/STATUS.md` | docs close |

---

### Task 1: connectome-dsrv — pure contract core + conformance table (pass 0)

**Files:**
- Create: `crates/connectome-dsrv/Cargo.toml`, `src/lib.rs`, `src/contract.rs`, `src/conformance.rs`
- Test: `crates/connectome-dsrv/tests/conformance.rs`
- Modify: root `Cargo.toml` (workspace members += `crates/connectome-dsrv`)

**Interfaces:**
- Consumes: `connectome_discovery::announce::Announce` (`encode() -> Vec<u8>`, `decode(&[u8]) -> Result<Announce, _>`, `verify() -> bool`, `expired(now) -> bool`, `sign(&CompositeSecretKey)`, `empty_sig()`), `HashCite` (`to_hex() -> String` 68 chars, `from_hex(&str)`, `encode(&mut [u8;66]) -> usize`, `digest_bytes()`), `cache::CACHE_MAX_TTL = 3600`.
- Produces (later tasks rely on these exact names):

```rust
// src/contract.rs
pub const MAX_RECORD_BYTES: usize = 8 * 1024;
pub const CACHE_CONTROL_CAP_SECS: u64 = 300;
pub const NEGATIVE_TTL_SECS: u64 = 30;

pub struct Entry { pub announce: Announce, pub bytes: Vec<u8>, pub expires_at: u64 }
impl Entry {
    pub fn from_announce(a: Announce) -> Self;            // bytes = a.encode(); expires_at = signed_at + min(ttl, CACHE_MAX_TTL)
    pub fn remaining_ttl(&self, now: u64) -> u64;         // saturating
    pub fn cache_control(&self, now: u64) -> String;      // format!("max-age={}", min(remaining, 300))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal { Malformed, Forged, KeyMismatch, Oversize, Stale, Expired, Capacity }
impl Refusal { pub fn status(self) -> u16; }  // Malformed/Forged/KeyMismatch→403, Oversize→413, Stale/Expired→409, Capacity→503

pub struct Store { capacity: usize, entries: HashMap<Vec<u8>, Entry> }  // key = crypto_id.digest_bytes().to_vec()
impl Store {
    pub fn new(capacity: usize) -> Self;
    pub fn handle_put(&mut self, path_key: &str, body: &[u8], now: u64) -> Result<Entry, Refusal>;
    pub fn handle_get(&self, path_key: &str, now: u64) -> Option<Entry>;
    pub fn len(&self) -> usize;
}

pub fn negative_cache_control() -> &'static str;          // "max-age=30"
pub fn well_known_body(store: &Store) -> Vec<u8>;         // dCBOR map {"version":"dsrv1","capacity":n,"policy":"id-only; last-wins","contact":""}

// src/conformance.rs
pub trait TableOrigin { async fn put(&mut self, key: &str, body: &[u8]) -> u16; async fn get(&mut self, key: &str) -> Result<Vec<u8>, u16>; }
pub struct Fixtures {
    pub a1: Vec<u8>, pub a1_key: String,        // valid, signed_at = T0, addr 10.0.0.1:1234
    pub a2: Vec<u8>,                            // same id, signed_at = T0+1 (newer)
    pub forged: Vec<u8>,                        // a1 with one corrupted signature byte
    pub expired: Vec<u8>,                       // signed_at = T0 - 7200, ttl 60 → dead at now = T0
    pub other: Vec<u8>, pub other_key: String,  // valid record under a different id
    pub miss_key: String,                       // well-formed hex68 no record uses
    pub oversize: Vec<u8>,                      // 9 KiB of junk
}
pub fn fixtures() -> Fixtures;                  // generate_keypair ×2, Announce::sign, T0 = 1_700_000_000
pub async fn run_table<O: TableOrigin>(o: &mut O, fx: &Fixtures);
```

`handle_put` order of checks (each its own guard): body.len() > MAX_RECORD_BYTES → `Oversize`; path_key not 68-char lowercase hex → `Malformed`; `Announce::decode` fails → `Malformed`; `!a.verify()` → `Forged`; `a.crypto_id != path key` → `KeyMismatch`; `a.expired(now)` → `Expired`; store at capacity and key absent → `Capacity`; existing entry with `signed_at == a.signed_at` → return existing (200 no-op); existing with `signed_at > a.signed_at` → `Stale`; else insert and return the new `Entry`. `handle_get`: parse key; entry absent → None; `expires_at <= now` → None (lazy expiry — the row is left for PUT-time cleanup; serving a dead record is forbidden).

- [x] **Step 1: Write the failing conformance table + core tests** in `tests/conformance.rs`:

```rust
// rows run_table asserts (9, exactly the spec §11 table):
// 1. PUT valid a1 → 200; GET a1 key → bytes == a1 exactly
// 2. PUT forged → 403
// 3. PUT expired → 409
// 4. PUT a2 then a1 (stale) → 409; GET still returns a2 bytes
// 5. PUT other-id record under a1's key → 403 (key ≠ crypto_id)
// 6. PUT a2 again (replay) → 200; GET bytes identical to after first a2 PUT
// 7. GET miss (random hex68) → 404
// 8. PUT 9 KiB body → 413
// 9. (core-only unit test) capacity-full store → 503
```

Plus core unit tests: `put_then_get_roundtrip_exact_bytes`; `pin_unsigned_announce_refused` (record with `empty_sig()`, otherwise valid → `Err(Forged)`); `pin_key_mismatch_refused`; `pin_stale_not_overwritten`; `get_expired_is_none`; `well_known_shape` (decodes to the four fields).

- [x] **Step 2: Run — watch it fail**

Run: `cargo test -p connectome-dsrv --test conformance`
Expected: FAIL — `contract` module / `Store` not implemented yet (compile error naming the missing items).

- [x] **Step 3: Implement** `contract.rs` + `conformance.rs` (the table drives a `Store` directly for pass 0 via a `CoreOrigin` adapter). Keep the crate dependency-honest: only `connectome-discovery`, `dcbor`, `tokio` (for the async trait), `dev: getrandom, rand_core`.

- [x] **Step 4: Run — green**

Run: `cargo test -p connectome-dsrv && cargo clippy -p connectome-dsrv --all-targets -- -D warnings`
Expected: PASS, clippy clean.

- [x] **Step 5: Mutation checks (pins 1–3)** — one at a time, in tree: remove the `a.verify()` check → `pin_unsigned_announce_refused` FAILS; remove the key-equality check → `pin_key_mismatch_refused` FAILS; replace the signed_at comparison with unconditional overwrite → `pin_stale_not_overwritten` FAILS. Revert each; re-run green.

- [x] **Step 6: Commit**

```bash
git add Cargo.toml crates/connectome-dsrv/Cargo.toml crates/connectome-dsrv/src crates/connectome-dsrv/tests
git commit -m "dsrv: pure contract core (verify-before-store, id-only, last-wins) + conformance table"
```

---

### Task 2: h3 origin server (feature `h3`, default) — conformance pass 1

**Files:**
- Modify: `crates/connectome-dsrv/Cargo.toml` (features + quinn/rustls/rcgen/h3/h3-quinn/bytes/http deps), `src/lib.rs` (`pub mod origin` behind `#[cfg(feature = "h3")]`)
- Create: `src/origin.rs`
- Test: `crates/connectome-dsrv/tests/origin_h3.rs`

**Interfaces:**
- Consumes: Task 1's `Store`, `Refusal::status`, `Entry::cache_control`, `negative_cache_control`, `well_known_body`, `run_table`/`TableOrigin`; `h3::server::Connection::new(h3_quinn::Connection::new(quinn_conn))`, `conn.accept() -> Option<RequestResolver>`, `resolver.resolve_request() -> (Request<()>, RequestStream)`, `stream.recv_data() -> Option<impl Buf>`, `stream.send_response(Response<()>)`, `stream.send_data(Bytes)`, `stream.finish()`; quinn `Endpoint` + rustls `ServerConfig` with ALPN `b"h3"`.
- Produces:

```rust
// src/origin.rs (cfg(feature = "h3"); http1 mirror in Task 3 shares these types)
pub struct OriginConfig { pub bind: std::net::SocketAddr, pub store_capacity: usize }
pub struct OriginHandle { pub local_addr: std::net::SocketAddr, /* stop word inside */ }
impl OriginHandle { pub fn stop(&self); }                     // idempotent watch word
#[derive(Debug)]
pub enum OriginError { Bind(std::io::Error) }                 // bind busy = THE named build refusal (spec §10)
pub async fn serve_h3(cfg: OriginConfig) -> Result<OriginHandle, OriginError>;
```

Serve loop: bind quinn endpoint (self-signed rcgen cert — ephemeral, never persisted: "no keys" per spec §2; bind failure → `OriginError::Bind`), `Arc<Mutex<Store>>`, accept QUIC conns under `tokio::select!` against the stop word; per conn spawn an h3 server connection; route by `(method, path)`:
- `PUT /v1/kv/<hex68>`: read body via `recv_data` capped at `MAX_RECORD_BYTES` — one byte past the cap → drain + `413`; call `handle_put`; 200 carries `cache-control: <Entry::cache_control(now)>`, refusals carry `Refusal::status()` and **no** cache headers.
- `GET /v1/kv/<hex68>`: `handle_get` → 200 + `application/cbor` + record bytes + cache-control, or 404 + `max-age=30`.
- `GET /.well-known/dsrv` → 200 + `application/cbor` + `well_known_body`.
- anything else → 404, no cache headers.

- [x] **Step 1: Write the failing test** `tests/origin_h3.rs`: a raw h3 loopback client harness (~60 test-only lines, mirroring hclient-native's own usage: quinn endpoint with a dangerous no-verify client config offering ALPN `b"h3"`, `h3::client::builder().build(h3_quinn::Connection::new(conn))`, spawn the driver on `poll_close`, `send_request` + `recv_response` + body read) exposing `async fn h3_request(ep, method, path, body) -> (u16, Vec<u8>)`; a `TableOrigin` adapter over it; test `h3_origin_passes_conformance_table` calls `run_table`. Plus `bind_busy_is_named_error` (bind two servers on one port → second `serve_h3` returns `Err(Bind)`) and `stop_word_ends_server` (after `stop()`, a new connection attempt times out/refuses). The whole file sits behind `#![cfg(feature = "h3")]` — with `h3` in `default`, an undecorated `cargo test -p connectome-dsrv` still compiles it, but the cfg keeps the file honest for `--no-default-features` runs.

- [x] **Step 2: Run — watch it fail.** Run: `cargo test -p connectome-dsrv --test origin_h3` — Expected: FAIL (no `serve_h3`).

- [x] **Step 3: Implement** `origin.rs` per the route table. Cargo:

```toml
[features]
default = ["h3"]
h3 = ["dep:quinn", "dep:rustls", "dep:rcgen", "dep:h3", "dep:h3-quinn", "dep:bytes", "dep:http"]
http1 = []
client = ["dep:hclient"]
# deps: quinn = { workspace = true, optional = true, default-features = false, features = ["log", "runtime-tokio", "rustls-aws-lc-rs"] }
# rustls = { workspace = true, optional = true }
# rcgen = { version = "0.14", optional = true, default-features = false, features = ["aws_lc_rs"] }
# h3 = { version = "0.0.8", optional = true }
# h3-quinn = { version = "0.0.10", optional = true }
# bytes/http = optional "1"
```

- [x] **Step 4: Run — green.** `cargo test -p connectome-dsrv && cargo clippy -p connectome-dsrv --all-targets -- -D warnings` — Expected: PASS (pass 0 + pass 1 over the same table).

- [x] **Step 5: Commit**

```bash
git add crates/connectome-dsrv
git commit -m "dsrv: h3 origin server on quinn (conformance pass 1)"
```

---

### Task 3: HTTP/1.1 origin (feature `http1`) — conformance pass 2

**Files:**
- Modify: `crates/connectome-dsrv/Cargo.toml`, `src/lib.rs`
- Modify: `src/origin.rs` (append the http1 arm behind `#[cfg(feature = "http1")]`)
- Test: `crates/connectome-dsrv/tests/origin_http1.rs`

**Interfaces:**
- Consumes: same contract core; tokio `TcpListener`/`TcpStream`.
- Produces: `pub async fn serve_http1(cfg: OriginConfig) -> Result<OriginHandle, OriginError>;` — same `OriginConfig`/`OriginHandle`/`OriginError` types as `serve_h3`.

Hand-rolled minimal HTTP/1.1 responder (house style — the upnp `soap` module already hand-parses HTTP; no hyper/axum): read request line + headers bounded at 16 KiB; parse `Content-Length` (absent on PUT → 411-length behavior: treat as 0 → decode failure → 403); body ≤ `MAX_RECORD_BYTES` else 413 + drain-then-close; respond `HTTP/1.1 <code>` + `Content-Length` + the same cache-control rules + `Connection: close`; close after one exchange (CDN origin-pull is fine with close; keep-alive is a named non-goal). Header sizes and body sizes are bounded **before** allocation grows past them (trivial-DoS bound).

- [x] **Step 1: Failing tests** `tests/origin_http1.rs`: raw TCP harness `async fn http1_request(addr, method, path, body) -> (u16, Vec<u8>, Option<String cache-control>)`; `http1_origin_passes_conformance_table` (`run_table` again); `bind_busy_is_named_error`; `oversize_put_is_413` (Content-Length 9 KiB); `garbage_request_is_400_or_close` (noise bytes never hang the server).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-dsrv --test origin_http1 --features http1` — Expected: FAIL (no `serve_http1`).

- [x] **Step 3: Implement** `serve_http1` sharing the route function with the h3 arm (one `route(store, method, path, body, now) -> Response` helper both transports call — the contract stays identical by construction).

- [x] **Step 4: Run — green.** `cargo test -p connectome-dsrv --features http1 && cargo clippy -p connectome-dsrv --all-targets --all-features -- -D warnings` — Expected: PASS (passes 0, 1, 2).

- [x] **Step 5: Commit**

```bash
git add crates/connectome-dsrv
git commit -m "dsrv: HTTP/1.1 origin behind feature (conformance pass 2)"
```

---

### Task 4: DsrvClient over hclient (feature `client`) — conformance pass 3 + static mirror e2e

**Files:**
- Modify: `crates/connectome-dsrv/Cargo.toml`, `src/lib.rs`
- Create: `src/client.rs`
- Test: `crates/connectome-dsrv/tests/client_conformance.rs`, `tests/static_mirror.rs`

**Interfaces:**
- Consumes: hclient alpha.20 — `hclient::Client` (Clone, no type params), `Client::builder(transport).build() -> Result<Client, _>`, `client.put(url)` / `client.get(url) -> RequestBuilder`, `RequestBuilder::body(impl Into<RequestBody>)` (`RequestBody: From<Vec<u8>>`), `.send() -> Result<Response<ClientBody>, Error>`, `Response::{status() -> StatusCode, collect() -> Result<Collected, Error>}`, `Collected::bytes() -> &Bytes`; transports: `hclient_native::Native::new(hclient_rt_tokio::Tokio, tls, resolver)` (HTTP/1.1+h2) and `Native::new(...).http3(hclient_native::H3::new(tokio_handle, tls, dns)?)` (h3), `hclient_tls_rustls::Rustls::{danger_accept_invalid_certs(), with_platform_verifier()}`, `hclient_dns::Overrides::new(hclient_dns_system::SystemDns::new(hclient_rt_tokio::Tokio))`.
- Produces:

```rust
// src/client.rs (cfg(feature = "client"))
pub struct DsrvClient { pub http: std::sync::Arc<hclient::Client> }
impl DsrvClient {
    pub fn new(http: Arc<hclient::Client>) -> Self;
    pub async fn put(&self, base: &str, a: &Announce, now: u64) -> Result<PutAck, ClientError>;
    pub async fn get(&self, base: &str, id: &HashCite, now: u64) -> Result<Option<Announce>, ClientError>;
}
pub enum PutAck { Stored, Stale }                              // 200 / 409
#[derive(Debug)]
pub enum ClientError { Http(hclient::Error), Refused(Refusal), Forged, Decode, BadBase(String) }
pub fn key_hex(id: &HashCite) -> String;                       // 68 lowercase hex
pub fn normalize_base(base: &str) -> Result<String, ClientError>;  // trims one trailing '/', requires a scheme; else Err(BadBase)
```

`put` semantics: URL `{base}/v1/kv/{key_hex(a.crypto_id)}`; 200 → `Stored`; 409 → `Stale`; 403/413 → `Err(Refusal::…)` mapped from status; transport error → `Err(Http)`. `get` semantics ("trust no one", spec §8): 200 → `Announce::decode` (fail → `Decode`) → `verify()` (fail → `Forged`) → `expired(now)` → **`Ok(None)`** (the in-flight-expiry rule, Review Focus 1) → else `Ok(Some(a))`; 404 → `Ok(None)`; 403/413 → `Err(Refused)`.

- [x] **Step 1: Failing tests.** `tests/client_conformance.rs`: build a loopback hclient (danger-accept-invalid-certs — justified in a comment: the record's own signature is the trust anchor per spec §8; origin TLS is transport hygiene only; production CDN fronts use public CAs via `with_platform_verifier`) — one HTTP/1.1 `Native` client and one h3 `Native::http3` client; `TableOrigin` adapters over `DsrvClient` against `serve_http1` and `serve_h3` origins; `client_passes_conformance_table_http1` + `client_passes_conformance_table_h3` (passes 3a/3b). Plus `base_url_normalization` (trailing slash tolerated; `"noscheme.example"` → `Err(BadBase)`) and the Review Focus pin `expired_in_flight_returns_none` (origin serves a record; `get` with `now` past `expires_at` → `Ok(None)`).
  `tests/static_mirror.rs`: a dumb test file server (tokio TCP, serves pre-written record bytes at `/v1/kv/<hex68>`, 404 otherwise — zero dsrv code, the spec's static-mirror profile); `dsrv_client_reads_static_mirror` (PUT against a mirror must fail with a non-2xx → `Err`; GET hits).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-dsrv --features client,http1 --test client_conformance --test static_mirror` — Expected: FAIL (no `DsrvClient`).

- [x] **Step 3: Implement** `client.rs`. Dev-deps gain the hclient stack: `hclient = { path = "../../../../hclient/crates/hclient", default-features = false, features = ["dangerous-insecure"] }` + `hclient-native` (feature `http3`), `hclient-rt-tokio`, `hclient-dns`, `hclient-dns-system`, `hclient-tls-rustls` (feature `dangerous-insecure`) — all `dev-dependencies` (the production composition lives in connectome-runtime, Task 5).

- [x] **Step 4: Run — green.** `cargo test -p connectome-dsrv --all-features && cargo clippy -p connectome-dsrv --all-targets --all-features -- -D warnings` — Expected: PASS — one table, four passes (core, h3 raw, http1 raw, hclient×2).

- [x] **Step 5: Mutation check (Review Focus 1 pin)**: remove the `expired(now)` check in `DsrvClient::get` → `expired_in_flight_returns_none` FAILS. Revert; green.

- [x] **Step 6: Commit**

```bash
git add crates/connectome-dsrv
git commit -m "dsrv: DsrvClient over hclient (conformance pass 3, both transports) + static-mirror e2e"
```

---

### Task 5: connectome-runtime skeleton — Runtime/Handle, stop word, persistence, modes

**Files:**
- Create: `crates/connectome-runtime/Cargo.toml`, `src/lib.rs`, `src/config.rs`, `src/runtime.rs`
- Modify: root `Cargo.toml` (members += `crates/connectome-runtime`)
- Test: `crates/connectome-runtime/tests/runtime_basic.rs`

**Interfaces:**
- Consumes: `ProfileRuntime::{bind, crypto_id, local_addr, profile (name, secret, cache: Mutex<DiscoveryCache>)}`, `connectome_node::runtime::{persist_cache, load_cache, now_secs}`, `DiscoveryCache::{insert, lookup_with_source, size}`, `SubnetPolicy`/`OpenPolicy`, Task 4's `DsrvClient` (dep only), hclient composition crates.
- Produces (exact names later tasks consume):

```rust
// src/config.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode { Embed, Attach, #[default] Auto }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NatMode { #[default] Auto, Off }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsrvTransport { H3, Http1 }
#[derive(Clone, Debug)]
pub struct DsrvOriginCfg { pub bind: std::net::SocketAddr, pub transport: DsrvTransport }
#[derive(Clone, Default)]
pub struct RuntimeConfig {
    pub mode: Mode,
    pub mdns: bool,             // default true
    pub px_secs: u64,           // default 5
    pub px_responder: bool,     // default true; daemon sets false when the relay role owns accept_bi
    pub dht: bool,              // default true (leaf mode without bootstrap — harmless, cures via PX/mDNS)
    pub nat: NatMode,           // default Auto
    pub origin: Option<DsrvOriginCfg>,
    pub dsrv_urls: Vec<String>, // default []
    pub dsrv_client: Option<Arc<hclient::Client>>,   // None → runtime builds the inner one (Task 6)
    pub policy: Option<Arc<dyn SubnetPolicy>>,       // None → OpenPolicy
    pub cache_path: Option<std::path::PathBuf>,
    pub ttl_secs: u32,          // default 3600
}

// src/runtime.rs
#[derive(Debug)]
pub enum BuildError { Bind(String), Malformed(String), Attach(String) }
pub struct Runtime { /* stop word sender + task joins + cache_path + profile */ }
impl Runtime {
    /// Call inside a tokio runtime (tasks spawn immediately).
    pub fn build(cfg: RuntimeConfig, rt: Arc<ProfileRuntime>) -> Result<(Runtime, Handle), BuildError>;
    pub async fn stop(self);            // word → tasks end → persist cache → done
}
#[derive(Clone)]
pub struct Handle { /* Arc<Inner>; Embed core or attach::Client */ }
pub struct RuntimeStatus { pub mode: &'static str, pub sources: usize, pub entries: usize }
impl Handle {
    pub async fn publish(&self, a: &Announce) -> Result<(), String>;   // verify + insert Source::Dht; Err("stopped") after stop
    pub async fn lookup(&self, id: &HashCite, now: u64) -> Result<Vec<(Announce, Source)>, String>; // expired filtered
    pub async fn status(&self) -> Result<RuntimeStatus, String>;
}
```

Build order (spec §10): load cache from `cache_path` (missing file = fresh start) **before** any backend starts → spawn origin task if `origin: Some` (bind busy surfaces here as `BuildError::Bind` — the only build error besides `Malformed`) → spawn backend tasks (this task wires none yet; the task-liveness counter `Arc<AtomicUsize>` + per-task `TaskGuard` (decrements on drop) land here). Stop word: one `tokio::sync::watch<bool>`; `Runtime::stop` sends, awaits joined tasks, persists. `Handle` after stop still answers `lookup` from cache; `publish` returns `Err("stopped")`.

hclient inner-client builder lives here (`fn build_default_client(rt_cfg) -> Result<Arc<hclient::Client>, BuildError>`): `Native::new(Tokio, Rustls::with_platform_verifier()?, Overrides::new(SystemDns::new(Tokio)))` — production TLS verified against public CAs; direct-to-origin self-signed deployments bring their own client via `dsrv_client` (stated plainly in the config docs; the CDN-front is the reference deployment). Stored as `Arc` and handed to the dsrv backend in Task 6.

- [x] **Step 1: Failing tests** `tests/runtime_basic.rs`: `embed_build_and_stop_roundtrip` (build with a real `ProfileRuntime::bind` on port 0 + `cache_path` in a tempdir; publish own signed record via `Handle`; lookup finds it; `stop()`; cache file exists on disk and reloads via `load_cache`); `pin_stop_word_blocks_publishes` (**pin 7, Handle half**: after `stop()`, `publish` → `Err`, cache unchanged); `stop_joins_origin_task` (**pin 7, task half**: build with `origin: Some(DsrvOriginCfg { bind: 127.0.0.1:0, transport: Http1 })` — runtime enables the dsrv `http1` feature; the origin answers on its port; `tokio::time::timeout(5s, runtime.stop())` completes and the port then refuses connections — the word demonstrably reached the task); `lookup_filters_expired`; `attach_mode_refuses_when_no_daemon` (`Mode::Attach` with no socket → `BuildError::Attach`); `auto_falls_back_to_embed` (no daemon → build succeeds in embed mode; `status().mode == "embed"`).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-runtime` — Expected: FAIL (crate skeleton only, no API).

- [x] **Step 3: Implement** config + runtime + the empty `attach` module placeholder (Client lands Task 11; `Mode::Attach`/`Auto` resolve attach by attempting `connect` — with no attach module yet, `Auto` falls to embed and `Attach` errors, which is exactly what the tests pin).

- [x] **Step 4: Run — green.** `cargo test -p connectome-runtime && cargo clippy -p connectome-runtime --all-targets -- -D warnings` — Expected: PASS.

- [x] **Step 5: Mutation checks (pin 7, both halves)**: (a) make `Handle::publish` ignore the stopped flag (always insert) → `pin_stop_word_blocks_publishes` FAILS. (b) remove `stop_rx` from the origin task's select (the word never reaches the task) → `stop_joins_origin_task` FAILS by timeout. Revert both; green.

- [x] **Step 6: Commit**

```bash
git add Cargo.toml crates/connectome-runtime
git commit -m "runtime: Runtime/Handle skeleton (embed/attach/auto, stop word, cache persistence)"
```

---

### Task 6: publisher — refresh cycle, monotonicity (pin 4), dsrv/DHT fan-out seam

**Files:**
- Create: `crates/connectome-runtime/src/publisher.rs`, `src/address.rs`
- Modify: `src/runtime.rs` (build spawns `publish_task`), `src/config.rs` (no change — uses `ttl_secs`, `dsrv_urls`)
- Test: `crates/connectome-runtime/tests/publisher.rs`

**Interfaces:**
- Consumes: `Announce::sign`, `Roles::{client(), relay()}`, `ipc::publish_local_announce`'s record shape as the precedent (`cert_hash = crypto_id.clone()`, `ttl` from config, addresses from the tracker), Task 4's `DsrvClient::{put, normalize_base}` (runtime enables the dsrv `client` feature; its `[dev-dependencies]` additionally enable dsrv's `http1` so the sink test can spin a real origin). The DHT fan-out is a channel seam so the publisher is testable before the overlay exists (Task 9 owns the receiver).

```rust
// src/publisher.rs
pub const REFRESH_NUM: u64 = 10;
pub const REFRESH_DEN: u64 = 21;                    // REFRESH_DIVISOR = 2.1, integer math only
pub fn refresh_period_secs(ttl_secs: u32) -> u64 { (u64::from(ttl_secs) * REFRESH_NUM) / REFRESH_DEN }
pub fn next_signed_at(last: Option<u64>, now: u64) -> u64;   // max(now, last+1) — pin 4's guard
pub fn own_announce(rt: &ProfileRuntime, addrs: Vec<SocketAddr>, roles: Roles, ttl_secs: u32, signed_at: u64) -> Announce;
/// One publish round: signed_at = next_signed_at(last_in_cache, now) → sign → insert own cache (Source::Dht)
/// → fan-out: dsrv PUT per configured URL (quiet per-URL failure, logged), DHT STORE via the sink.
pub async fn publish_round(rt: &ProfileRuntime, sinks: &PublishSinks, addrs: Vec<SocketAddr>, roles: Roles, ttl_secs: u32, now: u64) -> Announce;
/// DHT fan-out: the overlay task (Task 9) owns the receiver and STOREs every announce
/// to its k nearest contacts. `None` until Task 9 wires it — publish_round skips the hop.
pub struct PublishSinks { pub dsrv: Vec<(String, DsrvClient)>, pub dht: Option<tokio::sync::mpsc::UnboundedSender<Announce>> }

// src/address.rs
#[derive(Clone)]
pub struct AddressTracker { /* RwLock<Vec<SocketAddr>> + tokio::sync::watch<Vec<SocketAddr>> change events */ }
impl AddressTracker {
    pub fn new() -> Self;
    pub fn current(&self) -> Vec<SocketAddr>;
    pub fn update(&self, addrs: Vec<SocketAddr>) -> bool;   // true iff the set changed (republish trigger)
}
pub async fn publish_task(rt, cfg, tracker, sinks, stop_rx, alive);  // immediate first round; interval(refresh_period);
                                                                     // select on address-change → immediate round
```

`last_in_cache`: lock the profile cache, scan `lookup(own_id)` for max `signed_at` (the own record lives in the cache — that is how `last_published` survives restarts, spec §9).

- [x] **Step 1: Failing tests** `tests/publisher.rs`: `refresh_period_is_ttl_over_2_1` (3600 → 1714; 60 → 28; exact integer math); **proptest** `refresh_guarantees_second_attempt` (for arbitrary ttl in 60..=86_400: `2 * refresh_period(ttl) < ttl` — the margin invariant from spec §9); `pin_publisher_signed_at_monotonic` (**pin 4**: seed own cache record `signed_at = 1_700_000_000`, call `publish_round` with `now = 1_699_999_900` (clock jumped back) → produced `signed_at == 1_700_000_001`); `address_change_triggers_republish` (`update()` returns true on a changed set, false on identical; publish_task performs an immediate round on change — drive one round via the tracker and observe a newer `signed_at`); `dsrv_sink_puts_record` (publisher against a local `serve_http1` origin from Task 3 → origin GET returns the record).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-runtime --test publisher` — Expected: FAIL.

- [x] **Step 3: Implement** publisher + address tracker; wire `publish_task` into `Runtime::build` (roles: `client()` `|` `relay()` when the daemon relay flag is on — carried as `RuntimeConfig.roles_override: Option<Roles>`? No: **ruling** — roles belong to the profile owner; add `pub roles: Roles` to `RuntimeConfig` defaulting `Roles::client()`; connectomed sets relay in Task 12).

- [x] **Step 4: Run — green.** `cargo test -p connectome-runtime && cargo clippy -p connectome-runtime --all-targets -- -D warnings` — Expected: PASS.

- [x] **Step 5: Mutation check (pin 4)**: replace `next_signed_at` body with `now` → `pin_publisher_signed_at_monotonic` FAILS. Revert; green.

- [x] **Step 6: Commit**

```bash
git add crates/connectome-runtime
git commit -m "runtime: publisher (ttl/2.1 refresh cycle, signed_at monotonicity, dsrv fan-out)"
```

---

### Task 7: mDNS + PX backends move in (connectomed ad-hoc tasks die here at the runtime level)

**Files:**
- Create: `crates/connectome-runtime/src/backends/mod.rs`, `backends/mdns.rs`, `backends/px.rs`
- Modify: `crates/connectome-node/src/px_wire.rs` (`write_frame`/`read_frame` become `pub`, documented as the shared session-stream framing: u32-BE length prefix, 256 KiB cap); `src/runtime.rs` (spawn both when enabled)
- Test: `crates/connectome-runtime/tests/backends_mdns_px.rs`, `crates/connectome-runtime/tests/e2e_px.rs`

**Interfaces:**
- Consumes: `MdnsDiscovery::{new, register, browse, record_from_event}` (receives events via `recv_timeout`), `px_wire::{PX_REQ, write_frame, read_frame, answer_px_request}`, `px::{encode_request, decode_response}`, `SessionHandle::connection()`, `ProfileRuntime::{peer_ids, session_get, dial, profile}`.
- Produces:

```rust
// backends/mdns.rs — the connectomed mDNS block (main.rs:215-260) moves in verbatim-ish.
/// `mdns: None` = construction already failed (quiet degradation decided at build).
pub async fn mdns_task(rt: Arc<ProfileRuntime>, port: u16, mdns: Option<MdnsDiscovery>, stop_rx, alive);
// MdnsDiscovery is not Send across await — construct inside the task, or drive the sync receiver
// on a blocking thread and forward through an mpsc channel (ruling: use the channel; receiver.recv_timeout is blocking).

// backends/px.rs — px_wire::spawn_px's two loops move in; mode selects responder half.
pub enum PxMode { Full, RequestOnly }   // RequestOnly when the relay role owns accept_bi (dual accept races — plan 7 note)
pub async fn px_task(rt: Arc<ProfileRuntime>, secs: u64, mode: PxMode, stop_rx, alive);
pub async fn px_exchange(rt: &ProfileRuntime, peer: &SessionHandle, want: usize) -> Result<usize, SessionError>; // moved from px_wire
```

connectome-node keeps `PX_REQ`, `DEFAULT_WANT`, and `answer_px_request` (the relay-role demux answers through them); the spawn/request loops leave for runtime ownership.

- [x] **Step 1: Failing tests.** `backends_mdns_px.rs`: `mdns_unavailable_degrades_quietly` (**Review Focus 3**: `mdns_task(None, …)` ends promptly, the alive counter decremented, and a concurrently polled `Handle::status` still answers — runtime unharmed); `mdns_alive_task_inserts_into_cache` (construct a real `MdnsDiscovery` when the environment allows; if `new()` errors, the test self-skips with a printed reason — multicast in CI is a documented maybe); `px_task_full_exchanges_over_session` (two loopback `ProfileRuntime`s with a dialed session, `px_task(secs=1, Full)` on both, B's signed announce in B's cache → within ~3 s A's cache holds B's record, `Source::Px`); `px_request_only_still_requests` (RequestOnly on A, Full on B — A still pulls).
  `e2e_px.rs` (Review-Focus-grade e2e): `two_embed_runtimes_find_each_others_door` — two `Runtime::build` (mDNS off, dht off, px Full), sessions brought up by `dial` after seeding one bootstrap address each (the spec's bootstrap law: one crumb), each `Handle::lookup(other)` returns the peer's announce with a dialable address.

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-runtime --test backends_mdns_px --test e2e_px` — Expected: FAIL (no backends module).

- [x] **Step 3: Implement** both backends; spawn from `Runtime::build` per config (`mdns: true` → construct `MdnsDiscovery::new()` at build (sync), `None` → log "local discovery off" and skip; `px_secs > 0` → `px_task` with the configured mode).

- [x] **Step 4: Run — green.** `cargo test -p connectome-runtime -p connectome-node && cargo clippy -p connectome-runtime -p connectome-node --all-targets -- -D warnings` — Expected: PASS (node keeps its own tests green with the now-pub framing fns).

- [x] **Step 5: Commit**

```bash
git add crates/connectome-runtime crates/connectome-node/src/px_wire.rs
git commit -m "runtime: mDNS + PX backends move in (PxMode for relay-owned accept)"
```

---

### Task 8: FIND_NODE joins the verb family (connectome-discovery)

**Files:**
- Modify: `crates/connectome-discovery/src/dht.rs`
- Test: `crates/connectome-discovery/tests/dht.rs` (extend)

**Interfaces:**
- Consumes: `dht::{K, TAG_*}` module conventions (`[tag, …]` dCBOR arrays), `HashCite::{encode, decode}`, `dht::route_toward` / `xor_distance`.
- Produces:

```rust
pub const TAG_FIND_NODE: u64 = 4;
/// [TAG_FIND_NODE, target_triple_bytes]
pub fn encode_find_node(target: &HashCite) -> Vec<u8>;
/// Parse the request; return up to K candidate ids nearest `target` by XOR, nearest first.
/// Malformed request → empty vec (the family's serve_* convention).
pub fn serve_find_node(request: &[u8], candidates: &[HashCite]) -> Vec<HashCite>;
```

- [x] **Step 1: Failing tests** in `tests/dht.rs`: `find_node_roundtrip_orders_by_xor` (candidates shuffled → served order == `route_toward(target, candidates)` prefix, length ≤ K); `find_node_malformed_is_empty`; `find_node_ids_only_no_records` (the reply carries ids — records ride FIND_VALUE).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-discovery --test dht` — Expected: FAIL (no `TAG_FIND_NODE`).

- [x] **Step 3: Implement** both fns (idempotent read-only verb — family law holds by construction).

- [x] **Step 4: Run — green.** `cargo test -p connectome-discovery && cargo clippy -p connectome-discovery --all-targets -- -D warnings` — Expected: PASS (existing pins — including `forged_announce_rejected_at_store`, pin 8's origin — stay green untouched).

- [x] **Step 5: Commit**

```bash
git add crates/connectome-discovery/src/dht.rs crates/connectome-discovery/tests/dht.rs
git commit -m "discovery: FIND_NODE verb (k-nearest ids, family law)"
```

---

### Task 9: DHT overlay — k-bucket table, session transport, iterative lookup, leaf mode

**Files:**
- Create: `crates/connectome-runtime/src/backends/dht.rs` (table + overlay), or split `backends/dht/{table.rs, overlay.rs}` if the file passes ~400 lines
- Modify: `src/runtime.rs` (spawn when `dht: true`), `src/publisher.rs` (the `PublishSinks.dht` sink now points at the overlay's STORE fan-out)
- Test: `crates/connectome-runtime/tests/dht_table.rs`, `crates/connectome-runtime/tests/e2e_dht.rs`

**Interfaces:**
- Consumes: Task 8's `encode_find_node`/`serve_find_node`; `dht::{encode_store, serve_store, encode_find_value, serve_find_value, encode_ping, serve_ping, K}`; `px_wire::{write_frame, read_frame}`; `DHT_REQ = 0x44` tag byte; `ProfileRuntime::{peer_ids, session_get, dial, profile, crypto_id}`.
- Produces:

```rust
// backends/dht.rs
pub const DHT_REQ: u8 = 0x44;
pub struct RoutingTable { /* me: HashCite; 256 buckets by xor-prefix length; VecDeque LRU, K per bucket */ }
impl RoutingTable {
    pub fn new(me: HashCite) -> Self;
    pub fn note(&mut self, id: &HashCite);                  // insert/refresh LRU
    pub fn nearest(&self, target: &HashCite, k: usize) -> Vec<HashCite>;  // sorted by xor_distance, excluding me
    pub fn len(&self) -> usize;
}
/// One request/response exchange over an existing session: [DHT_REQ][len-framed dCBOR body] → framed reply.
/// body is a dht verb request (STORE/FIND_VALUE/FIND_NODE/PING); the responder demuxes on the verb tag.
pub async fn dht_exchange(peer: &SessionHandle, request: &[u8]) -> Result<Vec<u8>, SessionError>;
/// Respond loop half: accept_bi per peer session, demux DHT_REQ, serve via discovery::dht::serve_*;
/// FIND_NODE candidates = routing table ∪ cache ids (own id excluded).
pub async fn dht_task(rt: Arc<ProfileRuntime>, stop_rx, alive);
/// Iterative lookup: α = 3 parallel FIND_VALUE/FIND_NODE rounds over nearest-known, MAX_ROUNDS = 3, converge on
/// nearest known; records from replies insert Source::Dht (re-verified by serve-side already; cache re-checks).
pub async fn iterative_lookup(rt: &ProfileRuntime, table: &mut RoutingTable, target: &HashCite) -> Vec<Announce>;
/// Join: iterative_lookup(own id) seeded from cache contacts. Empty contacts ⇒ leaf mode (respond-only, logged).
pub async fn dht_join(rt: &ProfileRuntime, table: &mut RoutingTable);
```

Leaf mode (spec §6): no bootstrap contacts at join → the task runs responders only (incoming STORE/FIND served); the next PX/mDNS/dsrv record that names a peer cures the coma at the next join tick (the join retries on the refresh interval).

- [x] **Step 1: Failing tests.** `dht_table.rs`: `note_and_nearest_order` (proptest: `nearest(target, k)` is sorted by `xor_distance` and never contains `me`); `bucket_lru_cap_k` (K+1 notes in one bucket → oldest evicted); `dht_exchange_roundtrip` (two loopback sessions, STORE over `dht_exchange` → peer cache holds it — **pin 8 at the overlay level**: a forged STORE over the exchange is rejected and nothing inserts).
  `e2e_dht.rs`: `chain_a_b_c_store_at_a_find_at_c` — three runtimes A↔B↔C (sessions dialed pairwise: the one crumb each), DHT on; A publishes (STORE fans to k nearest = B, C via the publisher sink); C runs `iterative_lookup(A_id)` → A's announce arrives (it may route B→A or hit B's STOREd copy — either proves the hop).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-runtime --test dht_table --test e2e_dht` — Expected: FAIL.

- [x] **Step 3: Implement** table + transport + join/lookup; wire `PublishSinks.dht` (publisher STOREs self-announce to `table.nearest(own, K)` each refresh round) and spawn `dht_task` from build.

- [x] **Step 4: Run — green.** `cargo test -p connectome-runtime -p connectome-discovery && cargo clippy -p connectome-runtime --all-targets -- -D warnings` — Expected: PASS.

- [x] **Step 5: Mutation check (pin 8, overlay level)**: in `dht_exchange`'s responder path, skip the `serve_store` verification call (insert bytes blindly) → the forged-STORE test FAILS. Revert; green. (The original `serve_store` pin in `connectome-discovery/tests/dht.rs` remains untouched — spec §11 item 8 is "carries over unchanged".)

- [x] **Step 6: Commit**

```bash
git add crates/connectome-runtime
git commit -m "runtime: DHT overlay (k-buckets, session transport, iterative lookup, leaf mode)"
```

---

### Task 10: NAT driver — PCP → NAT-PMP → UPnP probe, lease refresh, address feed (pins 5, 6)

**Files:**
- Create: `crates/connectome-runtime/src/backends/nat.rs`
- Modify: `src/config.rs` (`NatMode` already there; add `NatOverrides { gateway: Option<IpAddr>, lifetime_secs: u32 }` default `lifetime_secs = 3600`), `src/runtime.rs`, `src/address.rs` (driver writes the tracker)
- Test: `crates/connectome-runtime/tests/nat_driver.rs`

**Interfaces:**
- Consumes: `connectome_pcp::client::map(gateway, &MapRequest) -> MapResponse { assigned_external_port, assigned_external_ip: Ipv6Addr, lifetime_secs, result_code }` (v4-mapped ip via `to_ipv4_mapped()`); `connectome_natpmp::client::request(gateway, &packet, want_op)` + `wire::{PublicAddressRequest, MapRequest { protocol, internal_port, suggested_external_port, lifetime_secs }, Response::{PublicAddress { external_addr: Ipv4Addr, .. }, Map { mapped_external_port, lifetime_secs, .. }}}`; `connectome_upnp::ssdp::{msearch_packet, parse_response}` + `soap::{get_external_ip_address_envelope, add_port_mapping_envelope, parse_external_ip_response, read_http_response, Protocol}` + `client::post`.
- Produces:

```rust
// backends/nat.rs
pub struct NatOutcome { pub external: Option<SocketAddr>, pub gateway: Option<IpAddr>, pub via: Option<&'static str>, pub lifetime_secs: u32 }
pub async fn map_port(local_port: u16, ov: &NatOverrides) -> NatOutcome;  // probe order PCP → NAT-PMP → UPnP; quiet None
/// Gateway discovery: cfg override first; else one SSDP M-SEARCH burst (mx = 3 s) — the reply's source IP is the
/// gateway candidate (and its LOCATION feeds the UPnP arm). No reply → None (quiet).
pub async fn discover_gateway(ov: &NatOverrides) -> Option<(IpAddr, Option<String location_url>)>;
pub async fn nat_task(rt, ov, tracker: AddressTracker, stop_rx, alive);
    // map → tracker.update([external]) on success; remap at lifetime * 10 / 21; failure → tracker keeps local set only,
    // logged, never demotes anything.
```

The external address may **only** come from a gateway protocol reply's fields (PCP `assigned_external_ip`, NAT-PMP `PublicAddress.external_addr`, UPnP `GetExternalIPAddress` response) — never guessed, never the local interface (pin 5's guard). UPnP device-description fetch (controlURL/service type extraction) is a small hand-rolled GET + tag scan reusing `soap::read_http_response` — the upnp crate has no XML dependency and gains none.

- [x] **Step 1: Failing tests** `tests/nat_driver.rs` (the codec crates' stub pattern): a NAT-PMP stub gateway on a bound UDP port (answers `PublicAddress { external_addr: 203.0.113.7 }` then `Map { mapped_external_port: 5555, lifetime_secs: 1200 }` — TEST-NET-3 addresses, never routable); `nat_pmp_path_maps_quic_port` (`map_port` returns `external == 203.0.113.7:5555`, `via == Some("natpmp")`); **pin 6** `foreign_gateway_replies_ignored` (a second stub on a different loopback IP answers first with a lying address; the driver still reports the real gateway's reply — the from-IP check end-to-end); **pin 5** `external_address_comes_from_gateway_reply` (mutation target: if the driver ever reports an address not derived from reply fields, this test — asserting the outcome against the stub's exact assigned values and that a stub which maps but assigns no address yields `external == None` — fails); `pcp_path_maps_when_natpmp_dead` (PCP stub, NAT-PMP port closed → PCP answer wins); `no_gateway_is_quiet` (no stubs → `NatOutcome { external: None, … }`, no error).
  PCP and UPnP arms ride their codec crates' own stubs/tests; the driver-level UPnP e2e stub (SSDP responder + description XML + SOAP responder) is a named non-goal for this plan — the arm is compiled and its parse fns are codec-tested; the integration stub is follow-up polish.

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-runtime --test nat_driver` — Expected: FAIL.

- [x] **Step 3: Implement** `nat.rs`; wire `nat_task` into build when `nat == Auto` (Off → never spawned), writing the tracker so the publisher republishes with the external door.

- [x] **Step 4: Run — green.** `cargo test -p connectome-runtime && cargo clippy -p connectome-runtime --all-targets -- -D warnings` — Expected: PASS.

- [x] **Step 5: Mutation checks**: (pin 5) replace the NAT-PMP external-addr derivation with the local bind address → `external_address_comes_from_gateway_reply` FAILS. (pin 6) drop the from-IP equality check in the driver's stub client usage → `foreign_gateway_replies_ignored` FAILS. Revert both; green.

- [x] **Step 6: Commit**

```bash
git add crates/connectome-runtime
git commit -m "runtime: NAT driver (PCP→NAT-PMP→UPnP probe, lease refresh, address feed)"
```

---

### Task 11: IPC discovery methods + attach client + transport move (pins: Review Focus 2, 4)

**Files:**
- Create: `crates/connectome-runtime/src/attach/mod.rs` (client + `default_base` env resolution), `src/attach/transport.rs` (**moved** from `crates/connectomed/src/ipc_transport.rs`)
- Modify: `crates/connectomed/src/lib.rs` (`pub mod ipc_transport` → `pub use connectome_runtime::attach::transport as ipc_transport;` shim — ctl and tests keep compiling untouched), delete `crates/connectomed/src/ipc_transport.rs`; `crates/connectomed/src/ipc.rs` (three new methods); `src/runtime.rs` (Attach/Auto resolution now real)
- Test: `crates/connectomed/tests/ipc.rs` (extend), `crates/connectome-runtime/tests/attach.rs`

**Interfaces:**
- Consumes: the moved `ipc_transport::{bind, connect, Server, IpcStream, default_socket_path}`; `ipc::handle` dispatcher conventions (`["cmd", args]` dCBOR arrays, errors are values).
- Produces:

```rust
// connectomed/src/ipc.rs (dispatch_sync additions — the daemon owns an embed Handle in DaemonState).
// House wire style (spec §4 arrow-notation reconciled to it — decision recorded in the plan header of Task 11):
// requests stay positional arrays [cmd, args]; replies are Maps {ok: v} / {err: text} (ipc.rs ok()/err()).
// ["discovery.publish", [announce_bytes]] -> {ok: null} | {err: reason}      // verify-before-store; Source::Dht
// ["discovery.lookup", [id_triple_66B]]   -> {ok: [announce_bytes…]}         // ranked, live-only (now-filtered)
// ["discovery.status", []]                -> {ok: {sources: u64, entries: u64}}

// connectome-runtime/src/attach/mod.rs
pub struct Client { /* base path + IpcStream per exchange (one-shot connect, the ctl pattern) */ }
impl Client {
    pub fn connect(base: &std::path::Path) -> Result<Self, AttachError>;       // socket missing → Err (Auto's fallback signal)
    pub async fn publish(&self, a: &Announce) -> Result<(), String>;           // spawn_blocking framed exchange
    pub async fn lookup(&self, id: &HashCite, now: u64) -> Result<Vec<(Announce, Source)>, String>;
    pub async fn status(&self) -> Result<RuntimeStatus, String>;
}
pub fn default_base() -> std::path::PathBuf;   // CONNECTOME_DIR override, else HOME/.config/connectome
                                               // (mirrors connectomed::config::config_dir_with — the rule is three
                                               //  lines and runtime cannot depend on the daemon binary crate)
```

`Client::status` synthesizes `mode: "attach"` — the wire reply carries only `{sources, entries}` (the daemon cannot know how the caller reached it); the caller's transport is the mode by definition.

`DaemonState` gains `discovery: Option<Handle>` (set for the default profile's runtime before the IPC loop starts); the three methods read/write through it, synchronously in `dispatch_sync` (embed handle — no block_on needed). `Handle::Attach`/`Auto` now attempt `Client::connect(&default_base())`; Auto falls back to embed on any attach error (spec §3: mode chosen at build, never switches mid-life).

- [x] **Step 1: Failing tests.** `tests/ipc.rs` (daemon side): `ipc_discovery_publish_ok_then_lookup_roundtrip` (publish signed bytes → ok; lookup by the 66-byte triple → the same bytes back); `ipc_publish_malformed_is_error_value` (**Review Focus 4**: truncated bytes / non-bytes arg → `{err: …}`, cache size unchanged); `ipc_publish_forged_is_error_value` (valid decode, bad signature → err, untouched); `ipc_discovery_status_shape` (`{sources, entries}` with plausible numbers). `tests/attach.rs` (runtime side): `attach_client_roundtrip_against_live_daemon_handler` (a test server thread running the real `ipc::handle` over the moved transport — publish/lookup/status mirror the embed results); `attach_unknown_method_is_error_value` (**Review Focus 2**: client asks a method the daemon doesn't know → `Err`, no panic); `auto_attaches_when_daemon_present` (Auto + live handler → `status().mode == "attach"`).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectome-runtime -p connectomed --test ipc --test attach` — Expected: FAIL.

- [x] **Step 3: Implement** the transport move (verbatim file move + shim), the attach client, the three daemon methods, Auto/Attach resolution.

- [x] **Step 4: Run — green.** `cargo test -p connectome-runtime -p connectomed && cargo clippy -p connectome-runtime -p connectomed --all-targets -- -D warnings` — Expected: PASS (connectomectl untouched via the shim).

- [x] **Step 5: Commit**

```bash
git add crates/connectome-runtime crates/connectomed
git commit -m "ipc: discovery publish/lookup/status + runtime attach client (transport moved into runtime)"
```

---

### Task 12: connectomed thin shell — `[discovery]` config, origin role, ad-hoc tasks deleted

**Files:**
- Modify: `crates/connectomed/src/config.rs`, `src/main.rs`, `src/ipc.rs` (DaemonState field from Task 11), `Cargo.toml` (+ `connectome-runtime`, `connectome-dsrv`)
- Test: `crates/connectomed/tests/config.rs` (new), `crates/connectomed/tests/daemon_wire.rs` (new)

**Interfaces:**
- Consumes: everything Tasks 1–11 produced.
- Produces:

```rust
// config.rs — serde on Config gains:
#[serde(default)] pub discovery: DiscoveryToml,
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryToml {
    mdns: Option<bool>,            // default true
    px_secs: Option<u64>,          // default 5
    dht: Option<bool>,             // default true
    nat: Option<String>,           // "auto" | "off", default "auto"
    origin: Option<OriginToml>,    // { bind: "ip:port", transport: "h3" | "http1" }
    dsrv_urls: Option<Vec<String>>,
}
impl DiscoveryToml { pub fn into_runtime_cfg(&self, first_profile: bool) -> Result<RuntimeConfig, String>; }
// validation: nat not in {"auto","off"} → Err; transport not in {"h3","http1"} → Err; bind unparseable → Err;
// dsrv_urls entries must normalize (client::normalize_base) → Err naming the entry. Malformed config is a named refusal at start.
```

`main.rs` rewrite of the discovery wiring: per profile → `Runtime::build(cfg_for(profile), Arc::clone(rt))` — the **first** profile carries `mdns`/`origin` (host singletons, spec §2) and lands its `Handle` in `DaemonState.discovery`; later profiles get `mdns: false, origin: None`. Deleted: the signed-local-announce block (publisher owns it), the mDNS block, both PX spawn arms (`px_responder = !cfg.relay`). Roles: `RuntimeConfig.roles = client() | relay()` when `cfg.relay`. Shutdown handler: `runtime.stop()` per profile (persists caches, ends tasks) instead of the raw persist-once block; the origin task ends via the runtime's stop word. Origin bind failure → `BuildError::Bind` printed as the named refusal and daemon exits nonzero (spec §10).

- [x] **Step 1: Failing tests.** `tests/config.rs`: `discovery_defaults` (empty TOML → mdns true, px 5, dht true, nat auto, no origin, no urls); `discovery_full_roundtrip` (every field set → parsed into the right `RuntimeConfig`); `discovery_malformed_refused_by_name` (nat "turbo" / transport "h2" / bad bind / bad dsrv URL → each a distinct Err naming the field). `tests/daemon_wire.rs`: `daemon_builds_runtime_and_serves_discovery_ipc` (daemon `main` logic is in `main.rs` — extract the runtime-build step into `pub fn build_discovery(dir, cfg, runtimes) -> Result<Vec<(Runtime, Handle)>, String>` in a lib module so the test can call it; assert: runtimes built, first Handle answers `status()`, `discovery.publish/lookup` work through the daemon `ipc::handle` against the built state); `origin_bind_conflict_is_named_refusal` (two builds with the same origin bind → second errs naming bind).

- [x] **Step 2: Run — watch it fail.** `cargo test -p connectomed --test config --test daemon_wire` — Expected: FAIL.

- [x] **Step 3: Implement** config + main rewrite + the `build_discovery` extraction.

- [x] **Step 4: Run — green.** `cargo test --workspace && cargo clippy --all-targets -- -D warnings` — Expected: PASS across the workspace (first full-workspace gate of the plan).

- [x] **Step 5: Commit**

```bash
git add crates/connectomed
git commit -m "connectomed: thin shell over runtime (discovery config, origin role, ad-hoc tasks deleted)"
```

---

### Task 13: Gates, docs, STATUS close

**Files:**
- Modify: `README.md`, `docs/superpowers/STATUS.md`, this plan (checkboxes)

- [x] **Step 1: Full gates**

```bash
cargo test --workspace
cargo clippy --all-targets -- -D warnings
cargo build -p connectome-crypto --no-default-features
cargo build -p connectome-frame --no-default-features
```

Expected: all pass; fix anything this plan shook loose before docs.

- [x] **Step 2: README** — new "Discovery runtime" section: embed example (`Runtime::build` + `Handle`), attach/auto modes, the `[discovery]` config sample (mdns/px_secs/dht/nat/origin/dsrv_urls), dsrv origin + client one-paragraph contract summary pointing at the spec, the Cloudflare-front deployment note (h3 at the edge, thin origin).

- [x] **Step 3: STATUS.md** — move this plan into **Done** (date, commits); trim Known gaps 1 (DHT iterative routing) and 2 (dsrv server mode) as landed; note the remaining follow-ups the spec §13 names (meshveil consumption, ESP32-C6 spike, GOST profile, AF_UNIX Windows, topic keyspace).

- [x] **Step 4: Commit**

```bash
git add README.md docs/superpowers/STATUS.md docs/superpowers/plans/2026-11-08-discovery-runtime.md
git commit -m "docs: discovery runtime landed (plan close, README, STATUS)"
```

## Out of this plan (spec §13 follow-ups, named not scoped)

- meshveil consumption (discovery distributes doors; peers.conf and `--at` retire to bootstrap-only) — its own spec/plan.
- gossip-announce push distribution; STUN server-reflexive; `connectome-door:` unified invite format.
- AF_UNIX on Windows once std stabilizes (the moved transport seam makes it mechanical).
- Topic keyspace via DHT; ESP32-C6 memory spike; GOST crypto-ID profile; UPnP driver-level e2e stub.
- hclient's own test-suite gaps this dogfooding surfaces — report upstream, don't patch hclient here.

## Self-review notes (author)

- Spec coverage: §2 shape → Tasks 1–5/12; §3 modes → Task 5 + Task 11 (Auto real resolution); §4 IPC + Windows note → Task 11 (Windows stays named-pipe via the moved transport; AF_UNIX follow-up untouched); §5 record plane/FIND_NODE → Task 8; §6 backends → Tasks 7, 9, 10 (dsrv is service not backend — origin in Tasks 2–3, client in 4/6); §7 contract → Tasks 1–4 (five functions, rulings, wire table, profiles 1/2 covered; profiles 3/4 are deployment shapes, no code); §8 trust → verify-before-store in Tasks 1/11, re-verify in Task 4, SubnetPolicy param in Task 5 config; §9 publish → Task 6; §10 lifecycle/config → Tasks 5/12 (bind-busy named refusal, quiet degradations, persistence, demote rule untouched); §11 testing → the table (Tasks 1–4), proptest (Task 6), all 8 pins placed (1–3: Task 1; 4: Task 6; 5–6: Task 10; 7: Task 5; 8: Task 9 + untouched origin pin), e2e set (Tasks 7, 9, 4 static mirror, 10 stubs); §12 standards — cited in code docs where each lands; §13 out of scope listed above.
- Type consistency: `OriginConfig`/`OriginHandle`/`OriginError` defined once (Task 2) and reused (Tasks 3, 12); `TableOrigin`/`Fixtures` defined Task 1, consumed 2–4; `RuntimeStatus` Task 5 consumed 11; `PxMode` Task 7 consumed 12; `DHT_REQ` Task 9 only.
- Placeholder scan: no TBD/TODO; every test named; every interface block carries exact signatures.
- Review Focus: five lines, five owning tests (Tasks 4, 11, 7, 11, 4+12).
