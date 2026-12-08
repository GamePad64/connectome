# connectome-client v1: embedded library (spec)

**Date:** 2026-12-06
**Status:** approved by owner 2026-12-08. D1 (per-app identity) confirmed 2026-12-06. Q1 (Peer message API), Q3+D4 (identity file fixed `default.key`, `.key`/PEM) decided 2026-12-08; Q2 stays as a plan-level verification duty (§11); Q4 (v1 §6.1 text) remains the owner's edit.
**Parent:** connectome v1 design §6.1 and §6.3. §6.1's identity rule is amended by §2 here. Shared endpoint spec (2026-11-25) is the daemon path and is not used here.
**Language:** English; conversation owner in Russian.

## 1. What and why

`connectome-client` is a Rust library an application links to run a complete connectome node inside its own process. Installing the application is enough: no daemon, no configuration, and the application's user does not need to know connectome exists.

v1 is embedded only. Attach to connectomed, the C ABI, and PKCS#12 export are out of scope (§10).

## 2. Decisions

| # | Decision | Source |
|---|---|---|
| D1 | Each application owns one profile. It is created on the application's first start and stored in the application's own directory. | Owner ruling, 2026-12-06 |
| D2 | The node always runs in `Mode::Embed`. `Mode::Auto` is not offered. | §8.1 |
| D3 | No daemon in v1. connectomed is not changed by this spec. | Owner: the daemon is a later optimization |
| D4 | The library's identity file is `{dir}/default.key` — `.key` extension, PKCS#8 PEM inside. The client assembles `Profile` from public fields instead of `Profile::load`/`create` (which hardcode `.seed`). connectomed's `.seed` naming is untouched. | Owner ruling, 2026-12-08 |

**D1 amends v1 §6.1.** That section says applications hold "no network identity of their own". It rejects two extremes: one system-wide ID (every context linkable, one seed compromise takes down every role) and an ID per application (multiplied discovery presence and key RAM). D1 takes the second extreme: a per-application ID answers the linkability and blast-radius reasons and pays the presence and RAM cost. Until §6.1 is updated, this spec is authoritative for embedded clients. connectomed's profile model is unchanged.

Costs accepted with D1:

- Each application has its own key, its own announce, and its own discovery presence. Peers see N applications, not one user.
- Losing the application's directory loses the identity. The library cannot recover it.
- Reinstalling or wiping the directory produces a new identity. Peers treat it as a new node.

## 3. Identity lifecycle

The identity file is `{dir}/default.key` (extension ruling by owner, 2026-12-08). Its format is the same as connectomed profile identity files (`connectome-crypto::seedfile` over `connectome-crypto::pkcs8`): PKCS#8 OneAsymmetricKey, PEM `-----BEGIN PRIVATE KEY-----`, `privateKey = mldsaSeed‖edSeed` (RFC 10073 §4.2), owner-only permissions, strict load. Because `Profile::load`/`create` hardcode the `{name}.seed` path, the client does **not** call them — it builds `Profile` directly from the struct's public fields (`name: "default"`, `secret` from `seedfile::generate_at`/`load_from` on the `.key` path, `cache: Mutex::new(DiscoveryCache::default())`). connectomed keeps `.seed`; the two extensions never meet.

On `open`:

1. File absent: `seedfile::generate_at` (exclusive create, mode 0600, PKCS#8 PEM) and assemble `Profile` from its result. This happens once per directory.
2. File present: `seedfile::load_from`. Group or other permission bits are refused; a wrong OID or a seed/publicKey mismatch is refused (`Pkcs8Error`).
3. File present but unreadable or malformed: `OpenError::Seed`. **The library never regenerates an identity.** A silent regeneration replaces the identity with no signal to anyone.

The crypto-ID is `Profile::crypto_id()` — a cite over SHA-256(composite SPKI DER), RFC 10073. It is stable across restarts (§9).

## 4. Public surface

Crate `connectome-client`, layer 5. Depends on `connectome-node`, `connectome-runtime`, and `connectome-gossip`. Anything not listed here stays private.

```rust
pub struct Client { /* private */ }

pub struct ClientConfig {
    /// Application directory. Holds `default.key` (PKCS#8 PEM identity file) and `discovery-cache`.
    pub dir: PathBuf,
    /// UDP port for the QUIC endpoint. 0 = ephemeral (default).
    pub port: u16,
}

impl Client {
    pub async fn open(config: ClientConfig) -> Result<Client, OpenError>;
    pub fn crypto_id(&self) -> HashCite;
    pub async fn dial(&self, id: &HashCite) -> Result<Peer, DialError>;
    pub async fn lookup(&self, id: &HashCite) -> Result<Vec<Announce>, Stopped>;
    pub async fn publish(&self, topic: &str, payload: &[u8]) -> Result<(), Stopped>;
    pub async fn subscribe(&self, topic: &str) -> Result<Subscription, Stopped>;
    pub async fn shutdown(self);
}
```

`Client` is not `Clone`. `shutdown` consumes it.

`lookup` returns only the `Announce`s. The `Source` tag from `Runtime::Handle::lookup` is dropped to keep the surface small.

`Peer` and `Subscription` have no final shape yet. §7 and open question Q1 cover `Peer`.

**Errors.** `OpenError` is `#[non_exhaustive]` with variants `Seed(io::Error)`, `Bind(io::Error)`, and `Runtime(BuildError)`. `Stopped` is a unit error returned only if the internal task has ended unexpectedly.

**`DialError`** is `connectome_node::dial::DialError` unchanged. No new type is introduced.

| Error | Meaning | Retry | Who acts |
|---|---|---|---|
| `NoCandidates` | No live announce for this ID yet. | Later, after discovery converges. | Application waits or calls `lookup`. |
| `AllFailed` | Every path (direct, punch, relay) failed. | Yes, with backoff. | Application. |
| `Auth` | The peer did not prove the dialed ID. | No. | Application treats the ID or the peer as wrong. |
| `Io(String)` | Local or transport I/O failed. | Yes, with backoff. | Application logs the string. |

The library does not redial in v1. Each `dial` is one attempt and the application owns retry policy.

## 5. Runtime assembly

`open` builds, in order:

1. `Profile` (§3).
2. `ProfileRuntime::bind(profile, config.port)`: one UDP socket for this application. This is not `SharedEndpoint`, which is the daemon's multi-profile path.
3. `spawn_accept_loop(&bus)`, so inbound sessions are accepted. `Bus::new` ignores its capacity argument and is unbounded (`connectome-node/src/events.rs`).
4. `Runtime::build(cfg, rt)`, starting from `RuntimeConfig::with_defaults()`. These fields are set explicitly:
   - `mode: Mode::Embed`. The default is `Auto` (`connectome-runtime/src/config.rs`); see D2.
   - `mdns: true`, `dht: true`, `px_responder: true`
   - `origin: None`, `dsrv_urls: vec![]`, `dsrv_client: None`
   - `roles: Roles::client()`, `realms: vec![]`, `policy: None`
   - `cache_path: Some({dir}/discovery-cache)`
5. One `GossipHandle` over a `RuntimePeers` adapter, owned by one background task.

The gossip task ticks every 500 ms. On each tick it ingests one framed read from each live peer and flushes outgoing events, the same loop connectomed runs today. It also serves `publish` and `subscribe` requests sent by the client over a channel, because `GossipHandle::subscribe` and `publish` take `&mut self`.

`RuntimePeers` (the `PeerSource` adapter) currently lives in `connectomed/src/main.rs`. It moves into `connectome-node` so the daemon and the library share it. This is a move with no behavior change.

`shutdown` stops the gossip task, stops `Runtime` (which persists the cache), and closes sessions.

## 6. Gossip semantics

- `publish` signs with the profile key. `GossipHandle::publish` takes the composite secret.
- `publish` queues the event and returns. Delivery happens on a later flush; `publish` does not wait for peers.
- `subscribe` yields events that arrive after `subscribe` returns. v1 has no replay of earlier events.
- Delivery is at-least-once with dedup, per v1 design §5. Applications that need exactly-once build it on top.

## 7. Peer channel (open)

`Peer` shape is open question Q1. The recommended form is a message API:

- `Peer::send(&mut self, payload: &[u8]) -> Result<(), SendError>`
- `Peer::recv(&mut self) -> Result<Option<Vec<u8>>, RecvError>`

Reason: a direct session exposes `open_stream` (`AsyncRead` and `AsyncWrite`), but a relayed pipe exposes only `send_chunk` and `recv_chunk` (`connectome-relay/src/relayed.rs`). A message API is the only shape both arms share. A stream API would make relayed peers second-class. Framing limits are set in the plan.

## 8. Alternatives considered

### 8.1 `Mode::Auto` in v1: rejected

In attach mode the application has no endpoint of its own. The node peers reach would be the daemon's, so `Auto` would silently change which node the application is. The daemon also has no command to adopt an application's profile. Attach is deferred to v2 with an explicit profile-adoption rule.

Having the daemon read each application's seed file is rejected separately: the daemon would then hold the keys of every application on the machine.

### 8.2 One shared profile per machine (v1 §6.1 as written): rejected for embedded clients

Two applications sharing one profile need a lock or a daemon. D1 avoids both.

### 8.3 Regenerate the seed on load failure: rejected (§3).

## 9. Tests

Security pins are mutation-tested. Each must fail when its guard is removed.

- **Identity stable.** `open` twice on one directory yields the same `crypto_id`.
- **Strict seed (pinned).** A group-readable identity file gives `OpenError::Seed`. Removing the permission check must fail this test.
- **No regeneration (pinned).** A corrupted identity file gives `OpenError::Seed`, and the file bytes are unchanged afterwards. Removing the no-regenerate guard must fail this test.
- **Mode pinned.** The `RuntimeConfig` built by the client has `mode == Mode::Embed`.
- **Loopback dial.** Two clients in one process. A dials B by crypto-ID with B's announce seeded into A's cache, the same pattern as `connectome-node/tests/dial.rs`. A gets a `Peer` and a message round-trips.
- **Gossip.** A publishes on a topic. B, subscribed, receives the event once both are connected.
- **Cache persists.** After `shutdown`, `discovery-cache` exists and loads on the next `open`.
- If message framing is added, it gets a proptest roundtrip.

## 10. Out of scope (v1)

- Attach to connectomed and the IPC protocol for library calls. The stream-header spec (2026-11-18) is approved but not implemented. It is needed for IPC channel names, not for embedded use. SAMv3 lessons for this are banked in §10.1.
- `Mode::Auto` and the C ABI. `connectome-ffi` is unchanged.
- PKCS#12 export and import. This is a separate module with its own plan, not part of `Client`.
- Relay and origin roles, realms, and multiple profiles per application.

### 10.1 Lessons from I2P SAMv3 (for the v2 attach design)

Checked against the official SAMv3 spec (i2p.net, updated 2026-07, accurate
for 0.9.70; fetched 2026-12-06). SAM exists because the I2P router is
mandatory; connectome v1 does not need an equivalent. Two of its design
points are the template for the v2 IPC pipe:

- **Session lifetime tied to the socket.** Spec, verbatim: "SAM sessions
  live and die with the socket they are associated with. When the socket is
  closed, the session dies, and all communications using the session die at
  the same time. And the other way around, when the session dies for any
  reason, the SAM bridge closes the socket." Both directions are the point:
  a crashed app cannot leak a daemon-held node, and a crashed daemon cannot
  strand apps on a dead session. A v2 attach protocol should copy this: the
  attach session ends when the UDS connection ends, whichever side dies.
- **Control line, then raw stream.** After `STREAM CONNECT`/`ACCEPT` the
  bridge answers one `\n`-terminated status line (and, with `SILENT=false`,
  one line naming the peer), and from then on the same socket is a raw byte
  stream to the peer until a side closes it. Exact pattern for a v2 dial:
  one reply line over IPC, then the pipe's `send_chunk`/`recv_chunk`
  forwarded without further framing. Note CONNECT opens a *second* socket
  to the bridge (own HELLO handshake); the session control socket stays for
  status — a v2 design must decide whether dial rides the same UDS or a
  per-dial one, and say so.
- Also confirmed for context: `SESSION CREATE STYLE={STREAM,DATAGRAM,RAW}
  ID=$nickname DESTINATION=$privkey|TRANSIENT`; datagrams ride a separate
  UDP port (7655); `NAMING LOOKUP` and `DEST GENERATE SIGNATURE_TYPE=`
  are the utility commands; SAM 3.1 added signature types, 3.2 port/protocol
  pass-through, 3.3 PRIMARY subsessions. i2pd does not support most 3.2/3.3
  features — a reminder that daemon-feature skew is real; v2 wire versioning
  must assume it.

## 11. Decided and open questions

- **Q1 — decided 2026-12-08.** Peer channel shape: the message API (§7).
- **Q2 — open, plan-level duty.** Inbound over relayed pipes: a client node is not a relay. Whether it can be the responder of a relayed pipe without the relay role is unverified. Until the plan verifies it, v1 promises inbound over direct sessions only.
- **Q3 — decided 2026-12-08, amended 2026-12-08 (D4).** Identity file name: fixed, extension `.key` — `default.key`. Content is PKCS#8 PEM (since the 2026-12-07 standards migration). `Profile::load`/`create` hardcode `.seed`, so the client assembles `Profile` from its public fields instead; connectomed's `.seed` naming is untouched.
- **Q4 — owner's edit, pending.** v1 §6.1 text is updated by the owner to match D1.

## 12. Compatibility

New crate. No wire change. `RuntimePeers` moves between crates with no behavior change. connectomed's behavior is unchanged.

## 13. Self-review

- **Placeholders:** none; §11 holds two decisions, one plan-level duty, and one owner edit.
- **Consistency:** D1 appears in §3 (per-directory seed) and §2 (costs). D2 appears in §5 and §8.1.
- **Scope:** one plan's worth of work: the crate, the move of one adapter, and tests.
- **Ambiguity:** none open. The `.key` name-vs-PEM-content pairing is decided (D4/Q3) and stated at both ends; the client bypasses `Profile::load`/`create` rather than renaming connectomed's `.seed`.
