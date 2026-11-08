# Discovery runtime (`connectome-runtime` + `connectome-dsrv`) — design

Date: 2026-11-08. Status: approved design, awaiting implementation plan.

Owner rulings baked in (from the brainstorm): discovery is part of
connectome (never meshveil-local); it is consumed two ways — the system
daemon holds the network and serves IPC, and the library either runs
everything in-process or attaches to the daemon when one is reachable;
all four backends plus the NAT driver land in this scope; **dsrv is a
contract-first origin server in its own crate** (HTTP semantics, CDN
in front is the reference deployment); **hclient is the client seam**
(owner's library, dogfooded); meshveil consumption is a named
follow-up.

## 1. Problem

The discovery layer is codecs without a life:

- `Facade` (publish/lookup over one ranked cache) exists but nothing
  drives it — connectomed wires mDNS and PX ad-hoc around the first
  profile.
- `dsrv` PUT/GET codecs are pure functions with no transport and no
  deployment story.
- DHT STORE/FIND_VALUE/PING codecs are pure with no routing table and
  no iterative lookup.
- Applications dial addresses by hand: meshveil's peers.conf supplies
  every door and `--at` seeds the first one. Until discovery
  distributes members' doors, that manual plane never retires.

Goal: one runtime crate that *lives* discovery — publishes the node's
own signed announce, gathers others', and serves results through a
single seam usable from a daemon, a library, or a library attached to
a daemon — plus a dsrv origin whose contract is small enough to
implement without our code at all.

## 2. Shape

Two new crates, layering over the existing ones:

```
connectome-discovery  codecs only: Announce, DiscoveryCache, Facade,
                      mDNS primitives, PX/DHT/dsrv codecs, SubnetPolicy
connectome-node       endpoint/session tables, dial (unchanged shape;
                      profile cache moves under runtime ownership)
connectome-runtime    NEW — the life of discovery:
                        Runtime::build(config) -> (Runtime, Handle)
                        Handle (Clone): publish / lookup / status
                        backend tasks: mDNS, PX driver, DHT overlay,
                        NAT driver, publish-refresh, dsrv client
                        attach::Client (IPC) + ipc wire types
connectome-dsrv       NEW — the dsrv origin: pure codec core
                      (validate-by-path+body) + h3 server (default)
                      + HTTP/1.1 server (feature); no sessions, no DHT
connectomed           thin shell: builds a Runtime at start, hosts the
                      discovery IPC methods and the dsrv origin role,
                      old ad-hoc tasks deleted
```

Dependency rules stand: runtime depends on discovery + node + session
(+ hclient, the client seam); dsrv depends on discovery only (the
pure core; transports behind features); connectomed depends on both;
applications (meshveil, pds later) will depend on one crate —
`connectome-runtime`. Connectome still never depends upward.

One runtime instance = one profile (one trust domain = one cache
fusion and one policy). Host-singleton surfaces (mDNS socket, dsrv
bind) stay first-profile-only, as today.

## 3. Consumption: one seam, two modes

`Handle` is the seam — one type for every consumer:

- **Embed**: the consumer calls `Runtime::build` itself; `Handle`
  calls into the in-process runtime.
- **Attach**: `Runtime::build` returns a `Handle` wrapping
  `attach::Client`, which speaks IPC to a running connectomed — the
  consumer's code cannot tell embed from attach.
- **Auto** (default): try attach (socket present and config allows),
  fall back to embed. Mode is chosen at `build`, never switches
  mid-life; changing modes means rebuilding the runtime.

The daemon and an embed on the same host each fuse their own cache —
two ranked views, a known and accepted cost; they converge through
the network itself (PX/DHT/dsrv), not through shared memory.

## 4. IPC

The transport is reused, not reinvented: `ipc_transport.rs` (unix
socket `~/.config/connectome/connectomed.sock`, Windows named pipe
`\\.\pipe\connectomed`), u32-BE framing, pure-std. New methods in the
existing `handle` dispatcher — dCBOR arrays, errors as values,
nothing panics across the socket:

```
["discovery.publish", [announce_bytes]] -> ["ok"] | ["err", reason]
["discovery.lookup",  [id_triple_66B]]  -> ["ok", [announce_bytes…]]
["discovery.status",  []]               -> ["ok", {sources: n, entries: n}]
```

`announce_bytes` is a fully signed `Announce::encode()`; the server
verifies before inserting (§8). Lookup returns the cache's ranked
result; verification and fusion stay on the daemon side. Pull-only:
dial loops poll, no subscriptions in this scope. Only announce bytes
and ids cross the socket — sessions, endpoints, keys stay on the
consumer's side; discovery suggests addresses, the consumer dials.

**Windows note.** std AF_UNIX on Windows (`std::os::windows::net`,
rust-lang/rust#150487) is nightly-only as of 2026-11 (stabilization
approved in direction, PR not landed); the v1 Windows path stays a
named pipe. Named follow-up: when the std API stabilizes, the Windows
branch of `IpcStream` switches to it — mechanical, seam untouched; the
pipe ACL-hardening v2 item stays regardless (AF_UNIX on Windows has no
file ACLs either).

**No RPC framework** (gRPC et al.) — deliberate: canonical dCBOR bytes
are an ecosystem invariant (hashable, signable); a handful of
request/response methods buy nothing from tonic/tower/h2; the IPC
transport is pure-std on both platforms and consumers are embeddable
libraries (and `ffi`) where the tonic stack is dead weight.

## 5. Record plane: one record, one verb family, many adapters

The consolidation ruling: every discovery surface shares one record
format and one verb family; a surface is an *adapter of the family
onto a medium*, never a new format.

- **Record**: `Announce` (the existing 9-field signed dCBOR record,
  pubkey self-contained). Exactly one.
- **Verbs**: `STORE [announce] -> ok|err` (verify-before-store),
  `FIND_VALUE [id] -> [announce…]`, `PING [] -> []`, plus PX
  (`[known…, want]` — sync over sessions). `FIND_NODE` joins the
  family for DHT routing (nearest neighbours).
- **Family law (0-RTT safety)**: every verb is idempotent; a verb
  that cannot be replayed safely does not join the family. Replay of
  STORE of the same record is a no-op — identical cache state.

Today dsrv (tags 1/2) and DHT (tags 1/2/3) already agree on shape and
store rule — the consolidation makes that an explicit contract and
merges the codec modules. `FIND_NODE` is new (routing needs
neighbour lists). mDNS stays the RFC 6762/6763 adapter (its live
record cannot carry a 3.3 KiB ML-DSA half — the v1 spec's own
analysis).

## 6. Backends

Ownership moves; protocols do not change:

1. **mDNS task** — today's ad-hoc connectomed wiring (register first
   profile, browse → cache inserts) moves in as a `Source::Mdns`
   backend. Config on/off.
2. **PX driver** — periodic `px_exchange` over live sessions (both
   connectomed spawn variants, including the relay-demux one) moves
   in unchanged.
3. **DHT overlay** — codecs exist. New: a k-bucket routing table
   (k=16, XOR metric over the ID digest); iterative lookup
   (α≈3 parallel FIND_VALUE, converge on nearest known); join boots
   from the current cache only (mDNS/PX/dsrv — no hardcoded nodes);
   STORE of self-announce to the k nearest on the refresh cycle.
   Transport is request/response over authenticated sessions, as the
   codec header states — **not** HTTP; h3 is dsrv's business.
   No bootstrap peers ⇒ leaf mode: incoming STORE/FIND served, no
   outgoing routing — a coma cured by the first PX/mDNS/dsrv record.
4. **NAT driver** — the landed codec crates (connectome-natpmp, -pcp,
   -upnp, 5505504) get a driver: probe the gateway PCP → NAT-PMP →
   UPnP, map the QUIC port, refresh by lease, and the learned
   external address joins the announce's `addresses`. Default on
   (`nat = "auto" | "off"`); a failed mapping is quiet degradation —
   local addresses publish, PX/mDNS/DHT work on.

Every backend lands its results in the one cache through the Facade's
merge; no backend authenticates anything (§8). dsrv is not a runtime
backend but a network service — its client is §7, its origin §7
below.

## 7. dsrv — the contract

**Definition** (one sentence): *a stateless, verify-before-store,
KV+TTL store of self-signed announce records ≤8 KiB over plain HTTP
semantics; anonymous write by key owner, read-all; the key routes,
the signature decides.*

### 7.1 The five base functions (from the v1 spec §4.1 matrix)

1. accept a signed announce (verify sig/TTL/size, store);
2. serve records by id;
3. TTL — records expire, publishers refresh;
4. stateless per request — restart loses nothing clients cannot
   re-publish;
5. untrusted — verifies before store; clients re-verify on read.

Everything else (rate limits, capacity, self-description) is
engineering these five, not new functions.

### 7.2 Rulings

- **id-only keyspace**: the key IS the record's crypto_id. A PUT
  where `key != record.crypto_id` is refused. The key grants no
  rights (routing-only was rejected — it buys topic-keyspaces nobody
  needs yet and buys spam surface); the signature decides authorship;
  id-only makes overwrite safe: only the key's owner can write it.
  The key is the record's wire triple (34/66 B, its own registry
  tag), not a hash-function assumption: the v1 profile pins SHA-256
  (`<hex68>`), and the contract is registry-agnostic, so a national
  profile id can ride the same routes later without a format change.
- **one record per key, last wins**: PUT overwrites when the new
  record's `signed_at` is newer; equal is a no-op (0-RTT replay
  shape); older answers `409 stale` (a useful diagnostic — the
  publisher is behind its own records). GET is deterministic:
  `200` + one record or `404`.
- **no PX aggregation**: dsrv is not a super-peer; PX lives on
  sessions, DHT covers many-publisher keys if a topic keyspace ever
  matters (named follow-up).

### 7.3 Wire contract

Paths (version prefix is the envelope — no version tag inside):

| Method | Path | Body | Responses |
|---|---|---|---|
| `PUT` | `/v1/kv/<hex68>` | announce bytes ≤8 KiB | `200` stored · `403` forged/malformed · `409` expired/stale · `413` oversize · `429` rate-limited · `503` backpressure |
| `GET` | `/v1/kv/<hex68>` | — | `200` + record (`application/cbor`) · `404` none |
| `GET` | `/.well-known/dsrv` | — | `200` + self-description (dCBOR: version, capacity, policy, contact) |

- **Validation is by path+body** — one pure function:
  `handle_put(path_key, body, now) -> Result<Entry, Refusal>` and
  `handle_get(path_key, now) -> Option<Entry>`. No headers are part
  of the contract: `key == record.crypto_id`, `announce.verify()`,
  TTL window, size — the record is self-sufficient.
- **No Content-Digest / If-Match / ETag-as-mechanism**: the in-record
  signature covers the exact bytes (any transit corruption fails
  verify); overwrite conflicts resolve by `signed_at` in the record.
  Content-Digest (RFC 9530) is redundant here — non-goal.
- **Headers for caches, record for the client**: responses carry
  `Cache-Control: max-age=min(remaining_ttl, 300)` on `200` and
  `max-age=30` on `404` (negative caching). The 300 s cap bounds
  worst-case staleness when PUT bypasses a cache. Truth about
  freshness lives in the record (`signed_at + ttl` checked by the
  client); HTTP caching headers exist only so standard caches behave.
- **Caching layers** (RFC 9111): a cache on the PUT path must
  invalidate the URI after a successful PUT (Cloudflare with PUT
  proxying enabled does this); a PUT that bypasses a cache relies on
  the max-age cap plus the publisher's refresh cadence. A stale CDN
  answer is safe by construction: the record is either still valid
  (slightly old door — dial retries cure it) or past its in-record
  TTL and rejected like a miss.
- **0-RTT**: GET/PUT idempotent by HTTP spec, family law agrees —
  h3 0-RTT is safe everywhere (edge TLS termination or quinn direct).

### 7.4 Profiles

1. **Active origin** (default): `connectome-dsrv` — the pure core
   plus an h3 server on quinn (constrained nodes reach it directly;
   quinn is already in every connectome binary's tree) and an
   HTTP/1.1 server behind a feature (for CDN origin-pull and
   dumb deployments). No sessions, no DHT, no keys — the minimal
   trust-less server. ~400 lines over the codec core; it doubles as
   the conformance harness.
2. **Static mirror**: the same read contract from *any* HTTP server
   with zero code — the publisher uploads records out-of-band
   (scp/git push/S3 sync), freshness bounded by upload cadence.
   "The publication point is any link."
3. **CDN in front** (the reference production deployment, e.g.
   Cloudflare): edge speaks h3 + TLS 1.3 + 0-RTT, caches GETs,
   shields and rate-limits; the origin stays thin on HTTP/1.1 or h3
   origin pull (both exist). PUT proxying is a deployment toggle;
   with it on, RFC 9111 invalidation keeps the edge fresh.
4. **Thick dsrv**: a full connectomed hosting the origin role too —
   same binary, DHT role on. Full nodes, not the thin origin.

A dsrv address is configured, never discovered.

### 7.5 Client side: hclient

The client seam is **hclient** (owner's library — HTTP/1.1, h2, h3 in
one `Client`, transport/TLS/runtime behind seams, RFC 9111 client
cache): `RuntimeConfig.dsrv_client: Option<Arc<hclient::Client>>` —
bring your own (own backends/TLS), else the runtime builds an inner
one. No hand-written h3 client is maintained in connectome. Any
standard HTTP client (curl, a browser, someone's reqwest) talks to
the same contract — the contract, not the library, is the standard.
Dogfood note: connectome discovery is hclient's first in-ecosystem
protocol consumer; hclient's RFC 9111 cache gives two-layer caching
(client + CDN) with zero custom code.

## 8. Trust

Discovery is untrusted — unchanged: a signature proves record
integrity (ranking: fresh signed above unsigned mDNS), the handshake
pin proves the peer. Signature-before-cache everywhere: dsrv PUT
(already), DHT STORE (already), IPC `discovery.publish` (new), dsrv
client re-verifies on insert ("trust no one"). A hostile origin or
CDN can grow stale or refuse — never forge.

RFC 9421 (HTTP Message Signatures) — rejected with a precise reason:
it authenticates the *transport request* (method/path/digest) for the
*server*, not the record for every later consumer; the signature dies
with the request while our records travel on (GET, PX, DHT, files)
and must stay self-verifiable at the point of consumption; its
algorithm registry has no ML-DSA and no composite. The anchor of
trust is the record, not the transport.

`Runtime::build` takes a `SubnetPolicy` (the existing trait:
`admit(&HashCite)`, `tier()`); default `OpenPolicy`. In this scope the
parameter exists and OpenPolicy ships; meshveil's journal tier (the
document names members, admit only them) is the follow-up that turns
discovery into a members-only bulletin board. Dependency direction
stays honest: trait in connectome, implementation above it.

`discovery.publish` exists for cache recovery and tests; permanent
publishers are the nodes themselves — nothing publishes another
identity's announce in normal operation.

## 9. Publish cycle

Every node publishes exactly its own announce (crypto_id, cert_hash,
addresses, roles, ttl=3600 default). Triggers, one mechanism:

1. runtime start (first publication);
2. address change — NAT mapping gained/lost/renamed, interface set
   changed ⇒ republish with the new addresses (outside the timer);
3. refresh loop at `(ttl * 10) / 21` seconds — the divisor is the
   named constant `REFRESH_DIVISOR = 2.1`, integer math as
   `(ttl * 10) / 21`. Not `ttl/2` on purpose: a hair-thin margin lets
   one lost publish or one busy peer kill the record at expiry; the
   2.1 margin guarantees a second attempt lands before the record
   dies (3600 → 1714 s vs 1800 s; the margin holds for ttl ≥ 60).
   The divisor is protocol, not configuration. DHT STORE refresh to
   k nearest rides the same cycle.

**Publisher monotonicity**: a publisher never rolls its `signed_at`
back — `signed_at = max(now, last_published + 1)` (a clock jump
backwards must not make the node's fresh record lose to its own
stale one at an origin). Last published value survives restarts (in
the cache persistence file).

## 10. Lifecycle, errors, config

`build` spawns all enabled tasks. One **stop word** (watch channel,
the `serve_and_sync_task` pattern): the word ends every task; a task
that dies alone (panic/error) degrades the runtime — cache and lookup
live on what remains, the loss lands in logs and `discovery.status`.
After the stop word the `Handle` still answers lookups from cache;
new publishes are ignored.

Quiet degradations, all named in status:

- mDNS unavailable → "local discovery off", the rest live;
- NAT unmapped → local addresses only;
- DHT without bootstrap → leaf mode (§6);
- dsrv origin unreachable → records from it simply age out; dial
  hints from config keep working;
- dsrv bind busy (origin role) → **named refusal at build** — the
  only build error besides a malformed config.

Cache persistence moves with the runtime (the existing
`persist_cache`/`load_cache`): load before backends start, save at
stop and on a timer (it also carries the last published `signed_at`
for §9's monotonicity). The demote rule is untouched: only
`dial_failed` demotes; nothing else — NAT failures included — ever
does.

Config: a `[discovery]` section in connectomed's TOML
(`mdns`, `px_secs`, `origin = none | {bind, transport: h3 | http1}`,
`dht = on | off`, `nat = auto | off`, `dsrv_urls = [...]`); the
library uses a `RuntimeConfig` struct with the same fields and
defaults. `REFRESH_DIVISOR` is not configurable.

## 11. Testing

Proptest invariants (deterministic cores): Facade merge keeps the
cache's ranking; the refresh period derives from `REFRESH_DIVISOR`
over random ttls; the dsrv pure core (`handle_put`/`handle_get`) is
exhausted by conformance vectors without any HTTP.

**Conformance vectors** — the standard, not the reference code:
byte-exact fixtures (PUT valid → 200; PUT forged → 403; PUT expired →
409; PUT stale → 409; PUT key≠crypto_id → 403; PUT replay → 200
no-op, identical state; GET hit → exact record bytes; GET miss →
404; oversize → 413). The same logical table runs against both
origin transports (h3 and HTTP/1.1) and against an hclient-based
client — three passes over one table is what makes the contract a
standard.

Mutation pins (each test proven able to fail when the guard goes):

1. dsrv accepts an unsigned announce (guard: verify-before-store);
2. dsrv accepts PUT where path key ≠ record crypto_id (guard:
   id-only);
3. dsrv overwrites with a stale record (guard: overwrite-if-newer);
4. the publisher rolls `signed_at` back (guard: monotonicity);
5. NAT driver reports a foreign external address (guard: the address
   comes from the gateway's reply, never elsewhere);
6. NAT driver talks to a foreign gateway (guard: replies accepted
   only from the gateway's IP — inherited from the natpmp crate pin);
7. the stop word fails to reach tasks (guard: after stop, no new
   publishes);
8. DHT serve_store's pin carries over unchanged.

E2E on loopback (existing style): two embed runtimes, mDNS off, one
PX session — each finds the other's door; hclient client against
both origin transports over the vector table; DHT chain A↔B↔C —
STORE at A, FIND at C routes through B; NAT against a stub gateway
(the codec crates' test pattern); static-mirror from a plain file
server.

## 12. Standards cited

Built on standards, cited not invented: RFC 6762/6763 (mDNS/DNS-SD),
RFC 6886/6887 (NAT-PMP/PCP), RFC 9000/9001 (QUIC, TLS 1.3 in QUIC),
RFC 9114 (HTTP/3), RFC 9110/9111 (HTTP semantics and caching —
including §4 invalidation), RFC 8615 (well-known URIs),
RFC 8949 (CBOR; dCBOR is its deterministic profile), the IANA COSE
algorithm registry (`MLDSA65_COSE = -49` already cited in
connectome-crypto), RFC 4648 (base32). Our layer on top: the Announce
record, the verb family, the dsrv contract.

## 13. Follow-ups and non-goals

Follow-ups (named, not this scope):

- **meshveil consumption** — dial addresses from discovery,
  `SubnetPolicy` journal tier from the document, peers.conf and
  `--at` retire to bootstrap-only; its own spec/plan;
- gossip-announce distribution (push-PX) — only if PX's pull model
  proves thin at real mesh sizes;
- STUN server-reflexive observation — for symmetric NATs, with the
  honest caveat that such an address is peer-bound and misleading as
  a published door;
- a unified `connectome-door:` invite format (today each app keeps
  its own lines);
- AF_UNIX on Windows once std stabilizes (§4);
- topic keyspace (tracker-lite, "who serves X") — via the *DHT*
  (hash-keyed STORE/FIND), never via dsrv's id-only contract;
- ESP32-C6 in-process discovery — a memory-budget spike (Wi-Fi stack
  + quinn + PQ rustls + ML-DSA verify on 512 KiB SRAM); the P4 class
  (768 KiB + PSRAM) is realistic; esp-idf (std) is in scope today
  for codecs and the attach mode; hclient's embassy runtime is the
  constrained path;
- a national (GOST) crypto-ID profile: Streebog-256 id under the
  existing `gost` feature (per-algorithm IANA identifiers for GOST
  hashes do not exist — verified finding 2026-09 — so the citation
  rides the Multihash/NamedInfo registry tags already reserved in
  `RegistryTag`), GOST R 34.10-2012 sign/verify for `announce`
  records, decode-branch + profile table + conformance vectors; the
  dsrv contract needs no change (id-only keyspace is
  registry-agnostic, §7.2).

Non-goals, with reasons: HTTP RPC frameworks over the dsrv contract
(gRPC et al. — the contract is three routes; semantics are HTTP's
own); RFC 9421 / DPoP (sign the transport request, not the record;
§8); COSE_Sign1 envelopes (COSE *algorithms* are already ours; the
record's own preimage signature is simpler and is the ecosystem
canon); Content-Digest/If-Match as contract parts (the in-record
signature covers bytes; §7.3); a rendezvous protocol (dsrv
publishes, relays transit — the niche is taken twice over); DNS
seeds (one config line when a public network exists); wide-area
DNS-SD (needs a zone you control; dsrv + an A record does it
without); DNSSEC/DANE (anchors trust in DNS — ours anchors in the
record); WebFinger (people-by-URI, a different problem); CoRE
Resource Directory (years in draft; static-mirror covers the niche
cheaper); BEP-44/DNS-TXT record carriage (the ML-DSA-65 half alone is
3309 B — PQ signatures do not fit foreign envelopes); raw-QUIC with a
custom ALPN for dsrv (h3 already covers it; a second transport is
the zoo this design exists to avoid); MCU-class in-process discovery
beyond the spike (attach mode and codecs are the constrained path).

The bootstrap law: from nothing comes nothing — an empty cache, empty
config, and no LAN always require exactly one external crumb (a dsrv
URL, an invite, an `--at`). Manual bootstrap never dies; it becomes
bootstrap-only.
