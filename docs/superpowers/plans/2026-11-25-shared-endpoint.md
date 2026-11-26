# Shared Endpoint Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use
> superpowers:executing-plans (controller-inline standing rule; no
> implementer subagents) to implement this plan task-by-task. Steps use
> checkbox (`- [ ` + `]`) syntax for tracking.

**Goal:** One UDP socket per machine hosting N profiles: the dialed
profile's crypto-ID rides the TLS SNI, a cert resolver picks the
profile's certificate, and one accept loop demultiplexes sessions into
per-profile tables.

**Architecture:** `connectome-session` gains the SNI wire form
(`sni_for`/`id_from_sni`) and dial sites pass it;
`connectome-node` gains `SharedCertResolver` (fail-closed) +
`SharedEndpoint::bind(profiles, port)` building `ProfileRuntime`s over
an injected endpoint, plus one shared accept loop keyed on the
bind-proof's claimed id; `connectomed` binds always through the shared
path.

**Tech Stack:** Rust 2024, quinn 0.11, rustls 0.23 (`ResolvesServerCert`,
`ClientHello::server_name()`), existing `connectome_session::tls`/
`cert` machinery.

**Spec:** `docs/superpowers/specs/2026-11-25-shared-endpoint-design.md`

## Global Constraints

- SNI form: `<34hex>.<34hex>.c` — three labels, lowercase hex, `.c`
  suffix; the only format-aware code is `sni_for`/`id_from_sni`
  (ECH-ready law, spec §3).
- Fail-closed resolver: missing/non-connectome/unknown SNI →
  `resolve` returns `None` → handshake aborts. No default cert.
- Session ownership law: the bind-proof's claimed id names the
  profile; SNI↔proof divergence cannot complete a handshake (client
  verifier-pin aborts it first); accept-side map lookup is the
  backstop.
- `ProfileRuntime::bind` (one profile, own socket) stays — embedded
  hosts and existing tests unchanged.
- connectomed binds **always** through `SharedEndpoint`, even for one
  profile (one code path law, spec §7).
- Unpinned `alpn_client_config` keeps SNI `"connectome"` → refused by
  the shared resolver (fail-closed; only loopback tests use it today).
- quinn/rustls versions stay as the workspace pins them; no new
  dependencies.
- Tests: `cargo test --workspace` from the connectome repo root; clippy
  `--all-targets -- -D warnings`; mutation pins must be proven to fail
  with the guard removed.

## Review Focus

1. **Unknown/garbage SNI at a shared server** — a peer dialing a
   nonexistent profile id (typo, stale cache) must get a handshake
   failure, never a wrong profile's certificate. Pin: Task 3
   `unknown_sni_handshake_fails`.
2. **Unpinned client at a shared server** — `alpn_client_config`
   (SNI `"connectome"`) must fail closed, never complete against any
   profile. Pin: Task 3 `unpinned_client_refused`.
3. **Cross-profile session-table pollution** — a connection dialed to
   profile X must land in X's table only, never Y's. Pin: Task 4
   `dial_x_lands_in_x_table_only`.
4. **SNI roundtrip integrity over random cites** — every cite must
   survive `sni_for`→`id_from_sni` and produce valid DNS labels
   (≤63 chars each). Pin: Task 1 proptest.
5. **Single-profile daemon regression** — a one-profile connectomed
   config must work exactly as before through the shared path. Pin:
   Task 5 `single_profile_daemon_roundtrip`.

---

### Task 1: SNI wire form (`connectome-session`)

**Files:**
- Modify: `crates/connectome-session/src/tls.rs` (add `sni_for`,
  `id_from_sni`), `crates/connectome-session/src/session.rs:136`
  (dial site), `crates/connectome-session/src/punch.rs:57` (punch
  dial site)

**Interfaces:**
- Consumes: `HashCite` (connectome-crypto), existing
  `client_config_for_pin(&HashCite)`.
- Produces:
  - `pub fn sni_for(id: &HashCite) -> String`
  - `pub fn id_from_sni(sni: Option<&str>) -> Option<HashCite>`

- [ ] **Step 1: Write the failing tests** (append to
  `crates/connectome-session/src/tls.rs` tests module; proptest where
  the crate already uses it — if the session crate has no proptest
  dev-dep, add a plain randomized loop with a seeded LCG instead, 256
  iterations, no new dependency):

```rust
#[test]
fn sni_roundtrip_is_exact() {
    let id = HashCite::new_sha256(&[7u8; 32]);
    assert_eq!(id_from_sni(Some(&sni_for(&id))), Some(id));
}

#[test]
fn sni_labels_are_dns_legal() {
    let s = sni_for(&HashCite::new_sha256(&[9u8; 32]));
    let labels: Vec<&str> = s.split('.').collect();
    assert_eq!(labels.len(), 3, "34+34+c");
    assert_eq!(labels[2], "c");
    for l in &labels[..2] {
        assert_eq!(l.len(), 34, "label fits DNS limit 63");
        assert!(l.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }
}

#[test]
fn sni_randomized_roundtrip_seeded() {
    // 256 seeded cites (no proptest dep): every id survives the pair.
    let mut state = 0x2545F4914F6CDD1Du64;
    for _ in 0..256 {
        state ^= state << 13; state ^= state >> 7; state ^= state << 17;
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&state.to_le_bytes());
        let id = HashCite::new_sha256(&b);
        assert_eq!(id_from_sni(Some(&sni_for(&id))), Some(id), "cite {state}");
    }
}

#[test]
fn id_from_sni_refuses_foreign_forms() {
    assert_eq!(id_from_sni(None), None);
    assert_eq!(id_from_sni(Some("connectome")), None); // unpinned literal
    assert_eq!(id_from_sni(Some("deadbeef.deadbeef.c")), None); // short hex, not a cite
    assert_eq!(id_from_sni(Some("AAAA.BBBB.c")), None); // non-hex
    let valid = sni_for(&HashCite::new_sha256(&[1u8; 32]));
    let upper = valid.to_uppercase();
    assert_eq!(id_from_sni(Some(&upper)), None, "case law: lowercase only");
}
```

- [ ] **Step 2: RED** — `cargo test -p connectome-session --lib tls`
  fails: `cannot find function sni_for`.
- [ ] **Step 3: Implement** in `tls.rs` (uses
  `connectome_crypto::cryptoid::to_hex`/`from_hex`):

```rust
/// SNI wire form for a target profile (spec §4): 68 hex chars split
/// into two 34-char labels plus the `.c` marker — the only code that
/// knows the format (ECH-ready law: a future ECH encrypts this same
/// inner SNI without touching anything else).
pub fn sni_for(id: &connectome_crypto::hashcite::HashCite) -> String {
    let hex = connectome_crypto::cryptoid::to_hex(id); // 68 lowercase
    format!("{}.{}.c", &hex[..34], &hex[34..])
}

/// Inverse of [`sni_for`]: `None` for absent, non-connectome, or
/// malformed names (fail-closed inputs are the resolver's problem).
pub fn id_from_sni(sni: Option<&str>) -> Option<connectome_crypto::hashcite::HashCite> {
    let sni = sni?;
    let (a, rest) = sni.split_once('.')?;
    let (b, c) = rest.split_once('.')?;
    if c != "c" || a.len() != 34 || b.len() != 34 {
        return None;
    }
    if !a.chars().chain(b.chars())
        .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    {
        return None;
    }
    connectome_crypto::cryptoid::from_hex(&format!("{a}{b}")).ok()
}
```

  Then the two dial sites — `session.rs` connect loop:

```rust
// was: "connectome",
.connect_with(config, addr, &connectome_session::tls::sni_for(&dialed_id))
```
  Wait — dial site is inside `connectome-session`; use
  `crate::tls::sni_for(&dialed_id)`. Same change in `punch.rs:57`:
  `*c, &crate::tls::sni_for(&peer_id))`.
- [ ] **Step 4: GREEN** — `cargo test -p connectome-session` passes
  (existing suites unchanged: they dial through `session::connect`,
  which now sends the SNI form; one-cert servers resolve by SNI? No —
  see ruling below).

  **RULING (carried):** one-cert `ProfileRuntime::bind` servers use
  `server_config_for` → `with_single_cert`, which ignores SNI entirely
  (rustls serves the one cert for any name). Existing loopback tests
  therefore pass unchanged. The client's verifier pins the cert, so
  correctness is unaffected.
- [ ] **Step 5: Commit** — `feat(session): SNI wire form for target profile (shared-endpoint spec §4)`

---

### Task 2: Shared cert resolver (`connectome-node`)

**Files:**
- Create: `crates/connectome-node/src/shared_tls.rs`
- Modify: `crates/connectome-node/src/lib.rs` (module decl), the
  resolver builds on `connectome_session::cert::{self_signed,
  ed25519_pkcs8}` (pub-crate export check below)

**Interfaces:**
- Consumes: `HashCite`, `CompositeSecretKey`,
  `connectome_session::cert::self_signed` (returns
  `rustls::sign::CertifiedKey`), `id_from_sni` (Task 1).
- Produces:
  - `pub struct SharedCertResolver` implementing
    `rustls::server::ResolvesServerCert` (fail-closed)
  - `pub fn shared_server_config(profiles: &[(HashCite,
    CompositeSecretKey)]) -> quinn::ServerConfig`

- [ ] **Step 1: Write the failing test**
  (`crates/connectome-node/tests/shared_tls.rs`, new):

```rust
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use connectome_node::shared_tls::{SharedCertResolver, shared_server_config};
use connectome_session::tls::{id_from_sni, sni_for};

fn sk(seed: u8) -> (HashCite, CompositeSecretKey) {
    let secret = CompositeSecretKey::from_parts(&[seed; 32], &[seed; 32]).unwrap();
    let id = connectome_crypto::cryptoid::crypto_id(&secret.public());
    (id, secret)
}

#[test]
fn resolver_picks_the_named_profile_cert() {
    let (x_id, x_sk) = sk(1);
    let (y_id, y_sk) = sk(2);
    let cfg = shared_server_config(&[(x_id.clone(), x_sk), (y_id.clone(), y_sk)]);
    let _ = cfg; // compiles + builds; behavior pinned through handshakes in Task 3

    // Resolver law, direct: the resolve() choice by ClientHello SNI.
    let resolver = SharedCertResolver::new(&[
        (x_id.clone(), x_sk),
        (y_id, y_sk),
    ]);
    // rustls ClientHello is not constructible outside rustls; pin via
    // the public helper instead (the resolver's map):
    let key = resolver.key_for(&x_id).expect("profile X's CertifiedKey");
    let cert = key.end_entity_cert().unwrap();
    let id_back = connectome_session::cert::cert_crypto_id(cert.as_ref()).unwrap();
    assert_eq!(id_back, x_id, "the map holds the right profile's cert");
    assert!(resolver.key_for(&HashCite::new_sha256(&[99u8; 32])).is_none(),
        "unknown id has no cert (fail-closed)");
}
```

  Note: `ClientHello` is not constructible outside rustls, so the
  fail-closed law itself is pinned end-to-end in Task 3 (real
  handshakes); here we pin the map's contents. `key_for(&HashCite)`
  is a test/observation accessor.
- [ ] **Step 2: RED** — `cargo test -p connectome-node --test
  shared_tls` fails: module `shared_tls` not found.
- [ ] **Step 3: Implement** `crates/connectome-node/src/shared_tls.rs`:

```rust
//! The shared-endpoint cert resolver (spec §5): one quinn server
//! config serving N profiles. Fail-closed: a ClientHello whose SNI
//! names no configured profile aborts the handshake (resolve → None)
//! — never a default certificate, never a wrong profile's key.

use std::collections::HashMap;
use std::sync::Arc;

use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use rustls::server::ClientHello;
use rustls::sign::CertifiedKey;

pub struct SharedCertResolver {
    by_id: HashMap<String, Arc<CertifiedKey>>,
}

impl SharedCertResolver {
    pub fn new(profiles: &[(HashCite, CompositeSecretKey)]) -> Self {
        let by_id = profiles
            .iter()
            .map(|(id, secret)| {
                let ck = Arc::new(connectome_session::cert::self_signed(secret, 24 * 365));
                (connectome_crypto::cryptoid::to_hex(id), ck)
            })
            .collect();
        Self { by_id }
    }

    /// The profile's key (test/observation seam).
    pub fn key_for(&self, id: &HashCite) -> Option<Arc<CertifiedKey>> {
        self.by_id.get(&connectome_crypto::cryptoid::to_hex(id)).cloned()
    }
}

impl rustls::server::ResolvesServerCert for SharedCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let id = connectome_session::tls::id_from_sni(client_hello.server_name())?;
        self.key_for(&id)
    }
}

/// One quinn server config serving every profile (spec §5): SNI
/// resolves the profile; unknown names abort the handshake.
pub fn shared_server_config(
    profiles: &[(HashCite, CompositeSecretKey)],
) -> quinn::ServerConfig {
    use quinn::crypto::rustls::QuicServerConfig;
    let resolver = SharedCertResolver::new(profiles);
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    tls.alpn_protocols = vec![connectome_frame::ALPN.to_vec()];
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).expect("server TLS 1.3 suites"),
    ));
    server.transport_config(connectome_session::tls::mesh_transport_config());
    server
}
```

  Visibility fix (part of this task): `mesh_transport_config` in
  `tls.rs:171` is crate-private — make it `pub` (pure transport-params
  builder, the shared config in another crate must reuse the exact
  same mesh transport law). `cert::self_signed` is already `pub`.
  `rustls::sign::CertifiedKey` comes through the return type.
- [ ] **Step 4: GREEN** — `cargo test -p connectome-node --test
  shared_tls` passes.
- [ ] **Step 5: Commit** — `feat(node): SharedCertResolver + shared_server_config (fail-closed; spec §5)`

---

### Task 3: Real handshakes through the resolver (end-to-end pins)

**Files:**
- Test: `crates/connectome-node/tests/shared_tls.rs` (append) — or a
  new `tests/shared_endpoint.rs` if the fixture grows; keep it in
  `shared_tls.rs` (same files law).

**Interfaces:**
- Consumes: `shared_server_config` (Task 2), `sni_for` (Task 1),
  `session::connect` (pinned dial), `session::accept` (bind-proof),
  `Profile` construction pattern from existing endpoint tests.

- [ ] **Step 1: Write the failing tests** — real QUIC over localhost,
  two profiles, one server endpoint:

```rust
use std::net::SocketAddr;
use quinn::Endpoint;

async fn shared_world() -> (
    Endpoint,                      // server (shared)
    (HashCite, CompositeSecretKey), // profile X
    (HashCite, CompositeSecretKey), // profile Y
    SocketAddr,
) {
    let x = sk(1);
    let y = sk(2);
    let server = Endpoint::server(
        shared_server_config(&[x.clone(), y.clone()]),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    // accept loop: for the handshake-level pins we drive accepts
    // manually (session::accept with the SNI-named profile's secret).
    (server, x, y, addr)
}

#[tokio::test]
async fn pinned_dial_completes_for_the_named_profile() {
    let (server, x, _y, addr) = shared_world().await;
    // Client: pinned dial to X over its own endpoint.
    let (c_id, c_sk) = sk(9);
    let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    // Server half: accept with X's secret (SNI said X).
    let x_secret = x.1.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = connectome_session::session::accept(incoming, None, &x_secret).await;
        }
    });
    let h = connectome_session::session::connect(
        &client, x.0.clone(), vec![addr], &c_sk,
    ).await.expect("dial to profile X completes");
    assert_eq!(h.peer, x.0, "peer id is the dialed profile");
}

#[tokio::test]
async fn unknown_sni_handshake_fails() {
    let (server, x, _y, addr) = shared_world().await;
    let (_c_id, c_sk) = sk(9);
    let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    let x_secret = x.1.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = connectome_session::session::accept(incoming, None, &x_secret).await;
        }
    });
    // Dial an id that is NOT a served profile: resolver → None →
    // handshake aborts; session::connect errors.
    let ghost = HashCite::new_sha256(&[99u8; 32]);
    let r = connectome_session::session::connect(&client, ghost, vec![addr], &c_sk).await;
    assert!(r.is_err(), "unknown SNI must fail the handshake");
}

#[tokio::test]
async fn unpinned_client_refused() {
    // SNI "connectome" (alpn_client_config's server name): the
    // resolver refuses it — handshake dies before bind-proof.
    let (server, x, _y, addr) = shared_world().await;
    let (c_id, c_sk) = sk(9);
    let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    let x_secret = x.1.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = connectome_session::session::accept(incoming, None, &x_secret).await;
        }
    });
    // Raw QUIC connect with the unpinned default config and the
    // literal name — bypasses session::connect's sni_for.
    let r = client
        .connect(addr, "connectome")
        .map_err(|e| panic!("{e}"))
        .unwrap()
        .await;
    assert!(r.is_err(), "unpinned SNI must fail closed at the shared server");
}

#[tokio::test]
async fn wrong_profile_secret_cannot_complete_handshake() {
    // MUTATION PIN (spec §6 law): the accept side must answer with the
    // SNI-named profile's secret. If it answers with Y's secret while
    // the client pinned X, the client's verifier aborts — the proof
    // reply itself never validates. This pins that no accept-side
    // mis-wiring can route a session to the wrong profile.
    let (server, x, y, addr) = shared_world().await;
    let (_c_id, c_sk) = sk(9);
    let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    let y_secret = y.1.clone(); // WRONG profile on purpose
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = connectome_session::session::accept(incoming, None, &y_secret).await;
        }
    });
    let r = connectome_session::session::connect(&client, x.0.clone(), vec![addr], &c_sk).await;
    assert!(r.is_err(), "dial to X must fail when the server answers as Y");
}
```

- [ ] **Step 2: RED** — `cargo test -p connectome-node --test
  shared_tls` — `pinned_dial_completes_for_the_named_profile` FAILS
  (the server accepts with X's secret and the cert served is X's by
  SNI — should pass… verify: if it passes immediately, the pin is
  weak; the RED expectation is that at least
  `unknown_sni_handshake_fails` fails *before* Task 2's resolver is
  wired into a real endpoint — but Task 2 landed it. So RED here
  means: any compile gap (missing test fixtures) — write fixtures
  first, watch the suite fail on unimplemented helpers where the task
  genuinely starts from red, otherwise record honest green).
  **Honest note for the executor:** if Task 2's resolver already makes
  all four green, that is expected — the pins are regression armor
  for Tasks 4–5; verify each by temporarily breaking the resolver map
  (one-line mutation, revert) and watching the corresponding test
  fail.
- [ ] **Step 3: Implement** — nothing new (Task 2 covers it); fix any
  fixture compile gaps (`sk` helper reuse, imports).
- [ ] **Step 4: GREEN + mutation sweep** — run the four; then break
  `SharedCertResolver::resolve` (return `self.by_id.values().next()
  .cloned()` — first key regardless of SNI) and confirm
  `unknown_sni_handshake_fails` + `unpinned_client_refused` FAIL;
  revert.
- [ ] **Step 5: Commit** — `test(node): handshake pins for the shared resolver (unknown SNI, unpinned, wrong-secret mutation)`

---

### Task 4: `SharedEndpoint` + one accept loop (`connectome-node`)

**Files:**
- Modify: `crates/connectome-node/src/endpoint.rs` (add
  `with_endpoint` constructor + `SharedEndpoint`),
  `crates/connectome-node/src/lib.rs` (re-export)

**Interfaces:**
- Consumes: `shared_server_config` (Task 2), `Profile`,
  `ProfileRuntime` internals (this task owns them), `session::accept`,
  `events::Bus`.
- Produces:
  - `ProfileRuntime::with_endpoint(endpoint: quinn::Endpoint,
    profile: Profile) -> ProfileRuntime` (crate-private or pub; used
    by `SharedEndpoint::bind`)
  - `pub struct SharedEndpoint { endpoint: quinn::Endpoint,
    runtimes: Vec<Arc<ProfileRuntime>> }`
  - `pub fn bind(profiles: Vec<Profile>, port: u16) ->
    std::io::Result<SharedEndpoint>`
  - `pub fn runtimes(&self) -> &[Arc<ProfileRuntime>]`
  - `pub fn spawn_accept_loop(&self, bus: &Arc<crate::events::Bus>)`
  - `pub fn local_addr(&self) -> std::io::Result<SocketAddr>`

- [ ] **Step 1: Write the failing tests**
  (`crates/connectome-node/tests/shared_endpoint.rs`, new):

```rust
use std::sync::Arc;
use connectome_node::endpoint::SharedEndpoint;
use connectome_node::events::Bus;

// Profile lives on disk (profile.rs: create seeds + key files).
// Follow tests/endpoint.rs's fixture verbatim:
fn profile(name: &str, dir: &std::path::Path) -> connectome_node::profile::Profile {
    connectome_node::profile::Profile::create(name, dir).unwrap()
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "shared-ep-{tag}-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn dial_x_lands_in_x_table_only() {
    let dir = tempdir("dial-x");
    let px = profile("x", &dir);
    let py = profile("y", &dir);
    let x_id = connectome_crypto::cryptoid::crypto_id(&px.secret.public());
    let shared = SharedEndpoint::bind(vec![px, py], 0).unwrap();
    let addr = shared.local_addr().unwrap();
    let bus = Arc::new(Bus::new(64));
    shared.spawn_accept_loop(&bus);
    let (x_rt, y_rt) = {
        let rts = shared.runtimes();
        (rts[0].clone(), rts[1].clone())
    };
    // Dial profile X from a separate client endpoint.
    let (c_id, c_sk) = client_keys(9);
    let client = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    let h = connectome_session::session::connect(
        &client, x_id, vec![addr], &c_sk,
    ).await.expect("dial to X completes");
    // The table accessor is session_get (no has_session exists):
    assert!(x_rt.session_get(&h.peer).is_some(), "X's table holds the session");
    assert!(y_rt.session_get(&h.peer).is_none(), "Y's table does not");
}
```

  Plus `accept_refuses_claimed_id_outside_profiles`: hand
  `session::accept`'s logic a proof for an id not among profiles —
  via the public path, dial a ghost id at the shared server and assert
  `y_rt`/`x_rt` both stay empty and the dial errors (overlaps Task 3's
  unknown-SNI pin at a higher layer — expected, cheap).
- [ ] **Step 2: RED** — `SharedEndpoint` not found.
- [ ] **Step 3: Implement** in `endpoint.rs`:

```rust
/// One endpoint serving many profiles (spec §6): the wire-level
/// mux. Owns the socket; each ProfileRuntime is built over the same
/// endpoint through `with_endpoint`.
pub struct SharedEndpoint {
    endpoint: quinn::Endpoint,
    runtimes: Vec<Arc<ProfileRuntime>>,
}

impl SharedEndpoint {
    pub fn bind(profiles: Vec<Profile>, port: u16) -> Result<Self, std::io::Error> {
        let entries: Vec<(_, _)> = profiles
            .iter()
            .map(|p| (
                connectome_crypto::cryptoid::crypto_id(&p.secret.public()),
                p.secret.clone(),
            ))
            .collect();
        let mut endpoint = quinn::Endpoint::server(
            crate::shared_tls::shared_server_config(&entries),
            std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        )?;
        endpoint.set_default_client_config(connectome_session::tls::alpn_client_config());
        let runtimes = profiles
            .into_iter()
            .map(|p| Arc::new(ProfileRuntime::with_endpoint(endpoint.clone(), p)))
            .collect();
        Ok(Self { endpoint, runtimes })
    }

    pub fn runtimes(&self) -> &[Arc<ProfileRuntime>] { &self.runtimes }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.endpoint.local_addr()
    }

    /// One accept loop for all profiles (spec §6): the bind-proof's
    /// claimed id names the profile (ownership law); sessions enter
    /// that profile's table, PeerUp fires on the bus. A claimed id
    /// outside the profile set is refused (backstop to the client-side
    /// verifier-pin, which already aborts the SNI↔proof divergence).
    pub fn spawn_accept_loop(&self, bus: &Arc<crate::events::Bus>) {
        let endpoint = self.endpoint.clone();
        let rts: Vec<Arc<ProfileRuntime>> = self.runtimes.clone();
        let bus = Arc::clone(bus);
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let rts = rts.clone();
                let bus = Arc::clone(&bus);
                tokio::spawn(async move {
                    // The first QUIC stream is the proof; claimed id
                    // resolves the profile BEFORE we spend a proof
                    // reply. read the proof raw, then delegate.
                    // Simplest correct shape: try accept against each
                    // profile? No — one connection, one proof read:
                    // peek the claimed id without consuming (session
                    // module owns the frame format) via a peek helper.
                    //
                    // Implementation: session::accept_multi — see below.
                    match connectome_session::session::accept_multi(
                        incoming, &rts_secrets(&rts), // [(id, secret)] pairs
                    ).await {
                        Ok((handle, profile_idx)) => {
                            let rt = &rts[profile_idx];
                            let peer = handle.peer.clone();
                            rt.session_up(handle.clone());
                            let _ = bus.publish(crate::events::NodeEvent::PeerUp(peer));
                            rt.watch_session(handle, Arc::clone(&bus));
                        }
                        Err(_) => { /* unauthenticated/unknown profile: dropped */ }
                    }
                });
            }
        });
    }
}
```

  This requires one **new session API**:
  `session::accept_multi(incoming, profiles: &[(HashCite,
  CompositeSecretKey)]) -> Result<(SessionHandle, usize),
  SessionError>` — reads the proof, finds `claimed` in the map,
  verifies with the claimed profile's secret, replies with that
  secret, returns the index. Refactor `session::accept` to delegate
  (`accept(incoming, expected, secret)` = single-entry `accept_multi`
  with the expected-pin check). Add it in this task, in
  `session.rs`, with its own unit coverage through the e2e tests here.
  `rts_secrets(&rts)` maps runtimes → `Vec<(HashCite,
  CompositeSecretKey)>` (profile id + secret from
  `rt.profile.secret` — `Profile.secret` is accessible in-crate).
- [ ] **Step 4: GREEN** — `cargo test -p connectome-node`; existing
  endpoint tests (bind path) unchanged.
- [ ] **Step 5: Commit** — `feat(node): SharedEndpoint — one socket, one accept loop, per-profile session tables (spec §6)`

---

### Task 5: connectomed wiring

**Files:**
- Modify: `crates/connectomed/src/build.rs` (bind through
  `SharedEndpoint`), `crates/connectomed/src/main.rs` (one accept
  loop), `crates/connectomed/tests/` (multi-profile pin)

**Interfaces:**
- Consumes: `SharedEndpoint::bind/runtimes/spawn_accept_loop/
  local_addr` (Task 4).
- Produces: daemon behavior — one port for N profiles (spec §7).

- [ ] **Step 1: Write the failing test**
  (`crates/connectomed/tests/shared_endpoint_daemon.rs`, new — follow
  the existing daemon test fixture pattern from
  `crates/connectomed/tests/ipc.rs` for config-on-disk setup):

```rust
// Two profiles in config; build_discovery must yield both runtimes
// over ONE port, and a pinned dial to either profile completes.
#[tokio::test]
async fn two_profiles_one_port() {
    let dir = tempdir("two-prof");
    // Config is serde-Default (config.rs); two profiles by map keys.
    let mut profiles = std::collections::HashMap::new();
    profiles.insert("work".to_string(), "open".to_string());
    profiles.insert("family".to_string(), "open".to_string());
    let cfg = connectomed::config::Config {
        profiles,
        ..Default::default()
    };
    // build_discovery(dir, cfg, &mut runtimes) — direct drive, the
    // pattern build.rs's own doc block names.
    let mut runtimes = Vec::new();
    connectomed::build::build_discovery(&dir, &cfg, &mut runtimes).unwrap();
    assert_eq!(runtimes.len(), 2);
    // Both runtimes share one local port (SharedEndpoint law).
    let a = runtimes[0].1.local_addr().unwrap().port();
    let b = runtimes[1].1.local_addr().unwrap().port();
    assert_eq!(a, b, "one UDP socket for both profiles");
}

#[tokio::test]
async fn single_profile_daemon_roundtrip() {
    // Regression (Review Focus 5): one profile through the shared path
    // behaves as before — pinned dial completes, session lands.
    // Same fixture with one profile; dial the default profile id.
}
```

  (Fixture body: same `tempdir` helper pattern as every connectomed
  test; single-profile variant inserts only "default" into the
  profiles map, dials its id, asserts `session_get(...).is_some()` on
  the one runtime after a `spawn_accept_loop` + `session::connect`
  roundtrip — read `tests/endpoint.rs` for the dial-side shape.)
- [ ] **Step 2: RED** — `two_profiles_one_port` fails: current code
  binds per-profile (two sockets; ports differ, or the second bind
  errors on a fixed port).
- [ ] **Step 3: Implement** — `build_discovery`: load all profiles
  first, `SharedEndpoint::bind(profiles, port)`, then iterate the
  returned `runtimes()` zipped with profile names into the existing
  per-profile `Runtime::build` loop (bodies unchanged).
  `main.rs`: replace `for (_, rt) in &runtimes { rt.spawn_accept_loop(&bus) }`
  with `shared.spawn_accept_loop(&bus)` — the SharedEndpoint must be
  kept alive alongside runtimes (add to DaemonState or hold in main).
- [ ] **Step 4: GREEN** — `cargo test --workspace` from repo root;
  clippy clean.
- [ ] **Step 5: Commit** — `feat(daemon): connectomed binds one shared endpoint for all profiles (spec §7)`

---

### Task 6: STATUS + gates

**Files:**
- Modify: `docs/superpowers/STATUS.md`

- [ ] **Step 1: Gates** — `cargo test --workspace`, `cargo clippy
  --all-targets -- -D warnings`, `cargo fmt --check`, no_std gates:
  `cargo build -p connectome-crypto --no-default-features` (same for
  connectome-frame). pds + meshveil workspace test runs (path-deps on
  connectome — SNI change must not break them; pds-net transport and
  meshveil dial via `session::connect`, which is Task 1's changed
  site — their loopback suites are the proof).
- [ ] **Step 2: STATUS** — gap 1 done row: "shared endpoint landed —
  SNI-routed profiles (`<34hex>.<34hex>.c`), fail-closed
  SharedCertResolver, SharedEndpoint one accept loop keyed on
  bind-proof claimed id, connectomed always shared; SNI plaintext
  trade named in spec §3, ECH follow-up tracked (gap 4)"; strike gap
  1 from the open list.
- [ ] **Step 3: Commit** — `docs: shared endpoint landed (STATUS gap 1; ECH follow-up remains)`

## Notes

- `ProfileRuntime::with_endpoint` and `SharedEndpoint` live in
  `endpoint.rs` (same file as the struct they wrap — the crate's
  file layout law; `shared_tls.rs` is separate because the resolver
  is pure TLS-layer, no session state).
- Do NOT touch meshveil/pds in this plan — their dials go through
  `session::connect`, which now sends the SNI form (Task 1); their
  own servers are one-cert (`server_config_for`, SNI-ignoring), so
  nothing breaks. Their adoption of `SharedEndpoint` is a follow-up.
- If `session::accept` refactoring into `accept_multi` grows
  contentious (proof peeking), the fallback shape is: accept against
  a **dummy** secret is impossible (the proof reply must be the
  profile's) — so `accept_multi` is load-bearing; do not shortcut it.
