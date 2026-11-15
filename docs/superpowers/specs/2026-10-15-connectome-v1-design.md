# Connectome v1 — decentralized protocol stack

**Date:** 2026-10-15
**Status:** v1 library closed (plans 1–6 + PeerDown + mDNS→cache); runtime landed (plans 7–8, dial + discovery runtime). Living checklist: `docs/superpowers/STATUS.md`.
**Language:** English (code and specs); conversation with the owner in Russian.
**Supersedes:** the "p2pnet" working name in `IDEA.md`; see §11 for naming.

## 1. What this is

Connectome is a decentralized protocol stack: peer-to-peer identity, transport,
discovery, gossip, and relay — simple enough to run on a modern microcontroller
(ESP32-C2 class), post-quantum by default, with no mandatory servers and no
central authority. It is the substrate the owner's applications sit on: PDS
(personal data store), MeshVeil (mesh VPN), Librevault (file sync), personal
agents' memory layers, and future browser clients.

One sentence: **a node is its cryptographic identity; everything else —
addresses, relays, roles — is signed, cacheable, replaceable metadata.**

### Decisions inherited from brainstorming (2026-10-14/15)

| Decision | Choice |
|---|---|
| Relationship to iroh | None in v1. Own QUIC stack (quinn + rustls); NAT traversal is ours. iroh rejected as "not open enough" (IDEA.md) |
| MCU target | Philosophy, not a hard v1 goal: no_std-readiness of the core crates is a gate; real ESP32 bring-up is post-v1 |
| Repository | New workspace `connectome`; pds and meshveil keep running on iroh and migrate later behind their interfaces |
| Cryptography | Own minimal PQ set inside connectome (composite Ed25519+ML-DSA-65 signing; session keys delegated to TLS hybrid X25519MLKEM768) |
| Wire format | Fixed binary framing on the hot path; dCBOR everywhere else (see §7.0 rule) |
| v1 scope | Full slice: NAT traversal + PQ session + relay + gossip (global/subnet) + discovery (mDNS, peer exchange, discovery server, DHT) |
| Languages | Code, comments, specs in English; conversation in Russian |
| Name | "connectome" (was "p2pnet" — too close to libp2p); crates `connectome-*`, daemon `connectomed` |

## 2. Architecture

```
┌────────────────────────────────────────────────────────────────┐
│ connectomed (daemon, multi-profile)     connectome-ffi (C ABI) │
├────────────────────────────────────────────────────────────────┤
│ connectome-node — runtime: profiles (trust domains), connection │
│   manager, role engines; wraps a shared QUIC endpoint           │
├───────────────┬──────────────────┬──────────────────────────────┤
│ connectome-   │ connectome-relay │ (future: blob RPC, WebRTC)   │
│ gossip        │ stream splicing, │                              │
│ global/subnet │ datagram wrap    │                              │
├───────────────┴──────────────────┴──────────────────────────────┤
│ connectome-discovery — trait Discovery + backends:              │
│   mdns | peer-exchange | dsrv | dht (Kademlia-lite, v1)         │
├─────────────────────────────────────────────────────────────────┤
│ connectome-session — QUIC handshake, identity binding (2 modes),│
│   relayed-mode in-band E2E handshake, replay protection         │
├─────────────────────────────────────────────────────────────────┤
│ connectome-frame — no_std: binary framing (hot path), error     │
│   tables, version constants                                     │
├─────────────────────────────────────────────────────────────────┤
│ connectome-crypto — no_std: composite signatures, crypto-ID,    │
│   registry-cited algorithm identifiers, HPKE for relayed E2E    │
└─────────────────────────────────────────────────────────────────┘
```

Layer rules:

- The **no_std boundary** runs through `connectome-crypto` and
  `connectome-frame`: they build without std; allocation only behind an
  `alloc` feature. Everything above is std/tokio. CI gates both crates with
  `cargo build --no-default-features`.
- **Every service above the session is behind a trait** whose definition lives
  in the lower crate and implementations sit beside it: `Discovery`
  (connectome-discovery), `RelayPolicy` (connectome-relay), `GossipStore`
  (connectome-gossip). `connectome-node` only composes.
- **One identity for everything.** The crypto-ID is the dial address, the
  gossip subject, and the relay name. There are no separate transport-layer
  identifiers.
- **A connection is a QUIC connection authenticated to a crypto-ID.**
  `dial(crypto_id)` → discovery returns candidates → QUIC handshake whose
  certificate must embed the composite public key hashing exactly to the
  requested crypto-ID — the pin is on the key, permanent because the ID
  *is* the key hash; the browser path pins certificate bytes instead (§3.6).
  Multiplexing is QUIC streams; no custom stream multiplexer.
- **Roles are policy, not node types.** `client` (outbound only), `relay`
  (accepts, forwards), `dsrv` (discovery server). Bits combine; config
  enables, `connectome-node` executes.
- **Endpoint is shared, Node is per-profile** (§6.2): the daemon hosts
  several `Node`s over one QUIC endpoint; the ClientHello carries the target
  crypto-ID and the server's cert resolver picks the matching profile.

Transport matrix:

| Link | Transport | Node configuration | Status |
|---|---|---|---|
| demon↔demon, MCU↔any | raw QUIC (own ALPN `connectome/1`) | base — the only mandatory one | v1 core |
| browser→demon | WebTransport (same endpoint, ALPN `h3`, feature-gated) | base + WT listener | v1, behind feature, never in no_std |
| browser↔browser | WebRTC data channels | maximal | future; signaling via connectome itself (demons act as signaling relays) |

Rationale for WebTransport alongside QUIC and WebRTC: browsers cannot do raw
QUIC — WebTransport *is* browser QUIC. Browser→demon over WebRTC would mean
the heavyweight non-PQ ICE/DTLS/SCTP stack on the demon; WT is the only cheap
PQ-capable bridge into a browser (91.6% browser support since Safari 26.4,
March 2026; `serverCertificateHashes` accepts self-signed short-lived ECDSA
certs ≤14 days — no CA). WebTransport binds to the same quinn endpoint via
`webtransport-quinn` (ALPN distinguishes paths), never `wtransport` (own
socket). Direct browser↔browser in v1 already works *through a relay*
(both legs PQ); future WebRTC only removes the relay from the data path.

**Reticulum (future integration point).** [Reticulum](https://reticulum.network)
is a cryptographic networking stack for challenged links (LoRa, packet
radio, serial) — the concrete path to the "LoRA" L2 of IDEA.md. The
integration shape is bounded by physics: QUIC does not run over LoRa-rate
links, so this is **not** a QUIC-over-Reticulum binding. Two realistic
forms, both post-v1 extension points: (a) a **transport binding** for
cold-path traffic only — connectome dCBOR messages (gossip events,
announces, successor records) carried over Reticulum Links, no hot-path
framing; (b) **gateway nodes** bridging a Reticulum island to a connectome
mesh, the gateway being a normal connectome relay. Crypto is compatible in
principle (Ed25519 exists in both; Reticulum has no ML-DSA today, so
PQ-hybrid binding over Reticulum links is a future Reticulum-side matter).
No v1 design impact beyond keeping transports pluggable — which the trait
layout already requires.

## 3. Identity and cryptography

### 3.0 Cryptographic agility: cite registries, assign nothing

Connectome invents **no algorithm identifiers**. Every algorithm on the wire
is cited as **(registry tag, value within that registry)** — never a bare
integer (the same value means different algorithms in different registries).
The cross-registry correspondence data comes from the **crypto-id-map**
repository (CC-BY-4.0, verified 2026-09; the verification date is part of the
data and is cited in the spec).

- **Registry tags** are the only thing connectome specifies: a small closed
  enum *of registries* (not algorithms): `1`=IANA-COSE alg, `2`=IANA-AEAD,
  `3`=HPKE, `4`=PKIX-OID, `5`=multihash, `6`=TLS (groups/SignatureScheme),
  `7`=Named Information. An algorithm added to IANA enters connectome with no
  spec change.
- An algorithm absent from every registry (e.g. BLAKE3) is not profile-usable
  until registered somewhere; the fix is upstream, not a private value.
- Unknown (tag, value) pair → hard error, never silent skip. Signatures and
  hashes over unknown algorithms are invalid.
- COSE_Key/JWK containers are **not** used — only registry *values*. Key
  bytes travel in connectome framing: length-prefixed, positional. The COSE
  integer-collision and field-loss footguns therefore do not apply.

### 3.1 Crypto-ID

A node generates a **composite key**: Ed25519 + ML-DSA-65 (both mandatory,
one device, one seed file).

```
crypto-ID = (1 /*IANA-COSE*/, -16 /*SHA-256*/, digest) where
digest = SHA-256("connectome-cryptoid-v1" ‖ len ‖ ed25519_pub ‖ len ‖ mldsa65_pub)
```

- 32-byte digest; length prefixes prevent "half-key" substitution. The
  `(registry, alg, digest)` triple is the wire form — different hash
  algorithms produce disjoint ID spaces.
- Textual form: lowercase hex of the 34-byte wire triple (68 chars).
  Binary on the wire; hex for humans, logs, invites. Hex carries no
  checksum — a mistyped ID parses fine and fails safely later (dial to a
  nonexistent peer), accepted deliberately for one canonical textual form.
  mDNS cannot carry 68 chars (63-byte DNS label limit) — the local-link
  encoding is specified in §4.1.
- The crypto-ID is immutable in v1 (§3.5).

Sizes (wire and MCU budget): public key ≈ 2 KiB (32 + 1952 B); composite
signature ≈ 3.4 KiB (64 + 3309 B). Crypto-bearing records are rare events,
not per-packet — this is why the design keeps signatures off the hot path.

### 3.2 Signatures

Everything signed (announces, gossip events, app-level proofs, successor
records) uses a **signature list**:

```
SignatureList = count ‖ (alg_cite, sig_bytes)ⁿ
```

Valid iff **every** entry verifies; each half signs the same message bytes.
The v1 profile requires exactly `{COSE -19 (Ed25519), COSE -49 (ML-DSA-65)}`
— a profile policy, not a format constraint; the format is neutral.
Same scheme and crates as pds-suite (`ed25519-dalek` + `ml-dsa`, both
no_std); rationale inherited: lattice cryptanalysis is younger than
elliptic-curve, the composite costs ~2% size.

For X.509 certificates (verifier-pin mode only) the PKIX composite
**MLDSA65-Ed25519-SHA512, OID `1.3.6.1.5.5.7.6.48`** is used — a live IANA
allocation (the Entrust-arc draft-00 OIDs are dead); OID-only registry,
cited as (4, OID).

### 3.3 Session keys: all KEM work is delegated to TLS

- Session keys for direct sessions always come from TLS 1.3 inside the QUIC
  handshake, group **X25519MLKEM768** (TLS registry 4588, RFC 10024; cited in
  prose only — no KEM code on our wire; X-Wing `0x647A` not cited: it is
  HPKE-only and connectome's KEM side is TLS). Native nodes and browsers get
  PQ key agreement identically, from their TLS.
- **Exception — relayed sessions (§8.3):** the relay terminates two TLS hops,
  so A↔B session keys cannot come from either. A relayed session runs an
  **in-band E2E handshake** over the spliced pipe: ephemeral X25519 +
  ML-KEM-768 (HPKE-style, cited as HPKE KEM registry ids per the
  crypto-id-map `kem.csv`) + mutual app-level proof →
  AEAD-protected frames. This is the only place the `ml-kem`
  dependency enters: as an `e2e` feature of `connectome-crypto` (the HPKE
  primitives), consumed by `connectome-session`'s relayed mode; direct
  sessions never execute KEM code. The alternative —
  "the relay sees plaintext" — is rejected: it breaks the stated threat model
  (relay sees who-talks-to-whom and sizes, nothing else).
- Browser-relayed legs: X25519 is universal; ML-KEM-768 exists in WebCrypto
  of current browsers; where absent the profile degrades to classical-only
  **with an explicit downgrade marker** in the handshake (spec'd, visible,
  policy-checkable).

### 3.4 Identity binding: two modes

- **(i) verifier-pin (native nodes):** the TLS certificate embeds the
  composite public key in its SubjectPublicKeyInfo; the pin is on the
  **embedded key** — its hash must equal the dialed crypto-ID. The
  certificate wrapper (validity, signature) is free to change on reissue;
  checked inside the handshake via a custom rustls certificate verifier.
  Zero cost after the handshake. The browser path pins certificate bytes
  instead (`serverCertificateHashes`), see §3.6.
- **(ii) app-level proof (browser/constrained):** first frame after session
  open: `sign_both("connectome-bind-v1" ‖ transcript_hash ‖ crypto_id)`.
  Anti-replay is free: the transcript hash binds the proof to this exact TLS
  session — replaying it in another session is impossible; no timestamps, no
  windows.
- A peer must verify **at least one** mode. Mode (ii) is the universal
  fallback: if the TLS provider cannot carry ML-DSA certificates (the
  rustls/aws-lc-rs question is deliberately left open from §1 — it is not a
  blocker), native nodes run through (ii) too.

### 3.5 Rotation: honest simplification

Crypto-IDs are immutable in v1. Compromise = losing the identity, mitigated
by **successor records**: a mutually-signed pair (old key: "my successor is
X"; new: "my predecessor was Y"), propagated via discovery (DHT/dsrv) and
gossip; old ID marked superseded. Application layers (PDS journals, etc.)
run their own recovery above — connectome does not know about their logs
and must not. Signal-style indirect identity (root key certifying current
composite) is deliberately postponed: another certification layer does not
pay for itself in v1.

### 3.6 Keys in discovery records

A discovery announce carries: `crypto_id`, `cert_hash` (the current
short-lived ECDSA cert — COSE `-9` ESP256, needed by
`serverCertificateHashes` for the browser path and usable for verifier-pin),
addresses, relay pointers, role bits — signed by the owner's composite
signature list (§3.2).

## 4. Discovery

### 4.0 The announce record

One signed object, shared by all mechanisms. All discovery messages are
**dCBOR** (cold path; canonical encoding means the signed bytes are the wire
bytes — no separate canonicalization step).

```
Announce = {
  crypto_id:  HashCite,        // whose announce
  cert_hash:  HashCite,        // current short-lived ECDSA cert
  addresses:  [Address],       // ip:port; empty for NATed clients
  relays:     [CryptoId],      // live control sessions with these relays
  roles:      bits,            // client | relay | dsrv
  signed_at:  u64,             // seconds, publisher's clock
  ttl_secs:   u32,             // cache bound; receiver policy caps it
  sig:        SignatureList,
  pubkey:     CompositePublicKey  // added plan 3 (2026-10-19): self-
}                               // contained records; the cache verifies
                                // without discovery (bind-proof precedent)
```

**Discovery is untrusted.** Authentication happens in the handshake (pin on
crypto-ID): a forged announce can only cause a failed dial, never
impersonation. The signature exists for **cache integrity** — records live in
other nodes' caches and travel through relays; a publisher signature makes
every cache self-verifying.

### 4.1 The trait and four backends

```rust
trait Discovery {
    async fn publish(&self, a: &Announce);
    async fn lookup(&self, id: &CryptoId) -> Vec<(Announce, Source, Freshness)>;
}
```

| Mechanism | Coverage | Signed records | v1 |
|---|---|---|---|
| **mDNS** | local link | no — live record, short TTL; handshake validates anyway; signature (3.4 KiB) does not fit mDNS | yes |
| **peer exchange** | "who do my peers know" | records travel with foreign signatures; responder never re-signs | yes |
| **discovery server (dsrv)** | global, where a server exists | yes | yes |
| **DHT (Kademlia-lite)** | global, server-free | yes | **yes** |
| ~~global gossip topic~~ | — | — | dropped: DHT replaced it |

- **mDNS**: service `_connectome._udp.local.`; the hex display form
  (68 chars) does not fit a 63-byte DNS label, so the instance name is
  **base32 (RFC 4648, no padding) of the same 34-byte wire triple** —
  exactly 55 chars, fits; the SRV record carries the port, TXT carries
  cert-hash and protocol version; IP comes from the source address. Both
  textual forms derive from the same 34 bytes — pure re-encode, no mapping
  table.
- **Peer exchange**: a request over an open session: "up to N fresh
  announces; here are IDs I know" → batch of announces; signatures checked
  on cache insertion.
- **dsrv**: minimal protocol `PUT(Announce)` / `GET(crypto-id)`. The server
  checks signature and TTL, stores, rate-limits. Nothing more: no prefix
  search, no profiling — queries stay anonymous. A "thick dsrv" (also
  participating in the DHT) is a configuration of the same binary, not a new
  protocol.
- **DHT (v1, Kademlia-lite)**: XOR metric over crypto-IDs, k-buckets
  (k=16), iterative lookup, `STORE(announce)` / `FIND_VALUE(id)` / `PING`.
  Nodes store records closest to their own ID (k nearest). Record TTL
  default 3600 s (announce's own `ttl_secs` caps it). Deliberately out of
  scope for v1: ACP emulation (independent id-spaces for anti-Sybil routing
  tables) — v2.
- **Cache and ranking**: results from all sources merge, dedup on
  (crypto-ID, sig), rank: fresher signature > direct address > relay
  pointer; failed dials demote the source.

**Pull vs push split:** discovery is pull (lookup on demand); gossip is push
(application records). Announces do not travel in gossip topics.

### 4.2 Privacy and roles

- **Global announce is opt-in.** Default is silence: a NATed client has no
  direct address to announce, and announcing existence globally is a leak.
  Global publishes by default only relays (it is their function) and nodes
  explicitly configured `public` (home servers).
- How a client is found anyway: through **relay pointers** — the client
  connects to a relay, the relay confirms, the client publishes (via that
  relay) a signed announce with `addresses: []`, `relays: [R]`. The seeker
  finds the record → dials R → R bridges.
- **Subnet announces** never leave the subnet (mDNS, topology-bounded
  gossip); **global announces** spread via dsrv/DHT.

### 4.3 Dial end-to-end

```
dial(crypto-ID B):
  lookup(B) in all sources → candidates, ranked
  for each: QUIC-dial with verifier-pin on B
    success → authenticated session (binding mode i or ii)
  direct failures → for each R in relays(B):
    dial(R) → RelayConnect(B) → R bridges
  all failed → error; retry with backoff; cache updated
```

Worst case two QUIC handshakes plus a bridge; LAN typical one.

## 5. Gossip

Push plane for application records (PDS journal notices, Librevault change
notices, successor records). Announces do not travel here (§4.1).

### 5.1 Topics, events, dedup

- **Topic = content address**: `TopicId = HashCite(description)` (name,
  membership policy, schema version). Subscribe knowing only the ID —
  self-naming like the crypto-ID.
- **Event** = dCBOR: `{topic, payload, published_at, publisher,
  sig: SignatureList}`. Validity is independent of the path it arrived by.
- **Event id** = `H(domain ‖ event bytes)`; seen-ids live in a size-policy
  LRU window. Duplicate: not re-relayed, not delivered twice. Delivery is
  **at-least-once with dedup**; applications needing exactly-once build on
  the dedup layer.

### 5.2 Global and subnet scopes

| Scope | Participants | Bound by |
|---|---|---|
| global topic | all subscribers | hop TTL + randomized peer selection (epidemic broadcast) |
| subnet topic | one subnet's nodes | relay policy only: forwards to intra-subnet links (mDNS peers, PX mesh) |

Subnet scope is **a relay policy, not a cryptographic boundary** — stated
honestly; strict confinement requires encrypting the payload under a subnet
session key (application's choice).

**Subnet membership tiers** (2026-10-18): `SubnetPolicy` is a trait in
connectome with two v1 implementations — `open` (any node on the link; the
mDNS default) and `static` (config-pinned allowlist of crypto-IDs). A third,
journal-backed tier — membership as a signed record journal (join/invite/
kick, deterministic replay, the meshveil model) backed by a **PDS store** —
lives *above* connectome (pds/meshveil side), plugged in through the trait:
connectome must never depend on pds (pds sits on connectome — a dependency
would be circular). No centralized config server exists at any tier; the
journal is replicated peer-to-peer.

### 5.3 Relay policy and anti-spam

Receive → verify signature → dedup → deliver (if subscribed) → relay to N
random live-session peers (default N=6, policy-configurable). Relaying is a
role, not an
obligation: the `relay` role bit covers gossip forwarding too (one role, two
traffic kinds). Anti-spam v1: per-publisher rate windows, unsubscribe from
topic/publisher; reputation systems are post-v1.

### 5.4 Usage profiles (video worked out explicitly)

- **Interactive calls: never topics.** Gossip has unbounded jitter, no
  congestion control, N-fold traffic multiplication. Calls run over direct
  QUIC sessions (datagrams, QUIC CC), relayed per §8.3 when direct fails.
- **Many-to-one in a LAN: subnet topic directly.** Camera/screen casting as
  events; LAN bandwidth covers epidemic fanout for 1080p. This is the
  "subnet multicast" of IDEA.md.
- **Global one-to-many: topic as control plane.** Manifest + chunk indices
  (HashCite per chunk) travel in the topic; chunks are pulled over direct
  QUIC sessions from publisher and peers (BitTorrent-live style). Scales to
  arbitrary audiences, seconds of latency — broadcasts, not calls.
- **Low-bitrate global (audio, ≤500 kbit/s, small audience):** allowed
  in-topic, flagged in the spec as not scaling.

## 6. Runtime, daemon, FFI

### 6.1 connectome-node

- **One core structure `Node`**: owns identity, session table, discovery
  cache, gossip state, role engines. The same API serves embedding (PDS,
  Librevault) and the daemon — the daemon is a thin wrapper.
- **Profiles = trust domains.** Applications hold **no** network identity of
  their own. A *profile* (work / family / personal — user-created) owns the
  composite key, its crypto-ID, its discovery presence. Rationale: one
  system-wide ID makes every context linkable by any peer (an ID is eternal,
  §3.5 — so is the linkability) and one seed compromise takes down every
  role at once; an ID per application would multiply discovery presence and
  key RAM. Default configuration: one profile `default` — newcomers see
  none of this.
- **Endpoint is shared, Node is per-profile.** The daemon hosts several
  Nodes over one QUIC endpoint (one UDP socket, shared mux). The ClientHello
  carries the target crypto-ID; the server's cert resolver
  (`ResolvesServerCert`) returns the matching profile's certificate.
  Browser WT path unaffected (identity is app-level there).
- Connections: session table keyed (profile, peer); lazy dial on demand +
  background maintenance (keep-alive, cache refresh); reconnect with
  exponential backoff + jitter.
- Event model: mpsc stream of `NodeEvent` (PeerUp/PeerDown, TopicEvent,
  RelayLoad…); subscribers (daemon, FFI, embedded) read what they need.
- Shutdown: graceful — stop accepting, drain gossip, close sessions with
  notification, persist caches.

### 6.2 connectomed

- **Why a daemon** (IDEA.md): one copy of keys and connections per machine;
  several applications (Librevault + PDS + VPN) share one network, one
  socket; **several profiles** live in one daemon.
- Config: TOML at `~/.config/connectome/config.toml`; a seed file per
  profile (0600); roles, relays, discovery servers, policies. Secrets live
  only in seed files.
- IPC: the same dCBOR messages over a local channel — unix domain socket on
  Linux/macOS, named pipe on Windows; `connectomectl` (status, peers,
  topics, relay…) speaks it. Without the daemon, the library runs
  standalone.

### 6.3 connectome-ffi

- cbindgen-generated C header over a stable C ABI: opaque handles, string
  parameters as `(ptr, len)`, callbacks as plain functions with `user_data`,
  no panics across the boundary (`catch_unwind` + error codes).
- Handles are (profile, operation) pairs. Async via a polling model
  (event flags with callbacks), no runtime transfer.
- First consumers per IDEA.md: language adapters; a Rust adapter crate
  offers both "link the library" and "talk to the daemon" paths.

## 7. Wire policy

### 7.0 The hot/cold rule

**Binary framing only on the hot path; dCBOR everywhere else.**
Criterion: is this parsed more than once per session, and does a relay parse
it? Yes → binary; no → dCBOR.

**The goal is performance, not traffic masking.** QUIC already provides
encryption and integrity; connectome adds nothing for obfuscation, and
traffic masking is explicitly not a goal (content confidentiality stays —
see §3.3, §8.3). The design hypothesis: simple positional frames keep relay
and endpoint processing at link speed — a relay forwards by reading one
fixed header and copying the rest. This is what distinguishes connectome
from "thick" mesh stacks whose layered framing pays per-hop parsing and
padding for resistance to traffic analysis that connectome does not claim.
The hypothesis is a test target, not an assumption (§10).

- **Hot path** (line rate, including relay forwarding, zero allocation):
  relay forwarding headers, session data frames, datagram encapsulation —
  fixed-layout, positional fields.
- **Cold path** (parsed once per connection/event): handshakes, app-level
  proofs, announces, DHT/PX messages, gossip events, control messages —
  dCBOR. Canonical dCBOR means signed bytes are wire bytes.

### 7.1 Framing (hot path)

Fixed headers: frame type, length, stream/flow metadata. Relay datagram
wrapper: `[session_id: u32 | len: u16 | payload]` — all a relay reads per
packet; payload is already E2E-protected (§3.3 relayed-session exception).
Stream
splicing is byte-level: the relay parses nothing inside streams.

### 7.2 Versioning

ALPN carries the protocol version (`connectome/1`); incompatible change =
new ALPN, side-by-side operation in v2. Unknown frame version, unknown
algorithm citation, unknown tagged dCBOR field beyond the supported version
→ **hard error, never silence** (protection against silent degradation in a
partially upgraded network).

## 8. Relay and roles

### 8.1 Roles

`client | relay | dsrv` — announce bits, combinable; policy in config,
execution in connectome-node. Roles are capability declarations, not
privileges.

### 8.2 Control protocol (cold path, dCBOR)

```
A → R:  RelayConnect { target: CryptoId, proof: app-level proof of A }
R → A:  RelayAccepted { session_id } | RelayDenied { reason }
R → B:  RelayRequest { from: CryptoId(A), session_id }
B → R:  RelayAccept | RelayReject
```

The relay authenticates both ends by app-level proof; it knows who asks and
for whom, never what.

### 8.3 Data path (hot path, binary framing)

- **Streams**: R splices A↔B QUIC streams byte-wise (chunk forwarding, zero
  content parsing). Bulk transfers (blobs) live here.
- **Datagrams**: the §7.1 wrapper. One hop in v1 — relays do not chain
  (structurally kills forwarding loops; multi-hop is post-v1, flag-gated).

### 8.4 RelayPolicy (trait, not hardcode)

```rust
trait RelayPolicy {
    fn admit(&self, from: &CryptoId, to: &CryptoId) -> Admit;
    fn budget(&self, from: &CryptoId) -> RateBudget;   // bytes/sec, window
}
```

v1 implementations: `open` (global limits — public relays) and `allowlist`
(meshveil-style network membership). Anti-abuse: concurrent-bridge limits,
byte budgets, deny-with-reason. Offline relay → sessions drop, its announce
pointer expires by TTL.

### 8.5 Relay vs TURN

A connectome relay **is** a TURN server that is an authenticated peer with
policy-based admission instead of username/password — no infrastructure to
buy, no paywall evolution (IDEA.md's core concern). TURN keeps two honest
niches, both post-v1 extension points, no v1 protocol impact: (a) future
browser↔browser WebRTC ICE in hostile NATs (a maximal-config node may
impersonate a TURN server over the same forwarding core, or use a configured
public coturn); (b) as a dial fallback in networks where no own relay is
reachable.

## 9. Error handling

- Fixed protocol error codes in binary frames (hot path) + detail strings in
  dCBOR (cold path). Classes: `transport` (network), `auth` (pin mismatch —
  fatal, no retry), `discovery` (lying source — demoted), `policy` (relay
  denied, with reason), `protocol` (format violation — disconnect).
- Unknown = error, never silence (§7.2).
- Timeouts: wire exchanges bounded (pds-net precedent: 30 s), retries with
  backoff + jitter at the dial/sync layer, not inside QUIC.

## 10. Testing strategy

- **Ratio rule from pds: tests ≥ code.** proptest on every parser: bytes →
  structure → identical bytes; random junk never panics.
- **Golden vectors** in-repo: fixed byte forms of Announce, frames,
  handshake messages — the codec contract for third-party implementations
  and the future MCU port; CI runs codecs against vectors.
- **Network tests without network**: Transport/Discovery traits mocked;
  two `Node`s on loopback in tokio::test; full two-node+relay flow in CI.
- **DHT simulation**: in-memory transport, N nodes, churn scenarios; lookup
  finds k nearest holders server-free.
- **no_std gate**: `cargo build -p connectome-crypto -p connectome-frame
  --no-default-features` in CI.
- **Relay throughput benchmark**: the link-speed hypothesis (§7.0) is
  measured, not assumed — relayed forwarding throughput vs a direct
  connection between the same hosts; recorded per release, regressions
  investigated before merge.
- Wire determinism: same input → same bytes on every platform (dCBOR
  canonical form; binary framing has no platform-dependent fields).

## 11. Crates and naming

| Crate | Contents | no_std |
|---|---|---|
| `connectome-crypto` | composite signatures, crypto-ID, registry citations, HPKE (relayed E2E) | yes (alloc feature) |
| `connectome-frame` | binary framing, error tables, version constants | yes (alloc feature) |
| `connectome-session` | handshake, binding modes, in-band E2E for relays | no |
| `connectome-discovery` | trait + mdns/px/dsrv/dht | no |
| `connectome-gossip` | topics, events, dedup, scopes | no |
| `connectome-relay` | control protocol, splicing, RelayPolicy | no |
| `connectome-node` | Node, profiles, event loop | no |
| `connectomed` | daemon | binary |
| `connectome-ffi` | C ABI | cdylib |

All names verified free on crates.io (2026-10-15). Working name history:
"p2pnet" (IDEA.md) rejected as too close to libp2p; "connectome" chosen (the
brain's wiring diagram: identity-heavy nodes, woven links).

## 11.1 GOST cipher suite profile (optional, post-v1 enablement)

A national-standard profile beside the v1 baseline, following the
crypto-id-map findings: Streebog, Kuznyechik, Magma and MGM have **no
IANA hash/AEAD/KDF identifiers** — GOST lives in the registries only as
*compositions*: TLS 1.3 cipher suites `0xC103`–`0xC106` (RFC 9367,
Kuznyechik-MGM / Magma-MGM, L/S rekeying) and SignatureScheme
`0x0709`–`0x070F` (GOST R 34.10-2012). Therefore:

- The profile cites the **TLS suite id** (registry tag 6) as the single
  composite citation — exactly the TLS 1.3 design ("a suite names the
  symmetric layer"), not per-algorithm cites that don't exist.
- Recommended suite: `0xC103` Kuznyechik-MGM-L; `Magma-MGM-L` `0xC104`
  for compatibility with older GOST deployments.
- Signature: GOST R 34.10-2012-256/512 cited as TLS SignatureScheme
  values (tag 6, `0x0709`+); parameter set (A/B/C/D) is profile policy.
- The preimage/handshake structure is unchanged: the GOST suite slots
  into the same SignatureList/array shapes; only the cited algorithms
  and the KDF (Streebog-256 as HKDF hash — an out-of-registry
  algorithm, cited by the suite id) differ.
- Enablement: behind a `gost` feature (like `e2e`); Rust crates exist
  and are maintained (`kuznyechik` 0.9, `streebog` 0.11, 2026-03/04);
  no `no_std` requirement for this feature. Use case: regulated
  environments mandating GOST; v1 baseline (Ed25519+ML-DSA, X25519MLKEM768)
  remains the default and is not negotiable inside GOST-only enclaves
  (a GOST-only peer refuses to interop with the PQ profile — by design,
  policy is per-deployment).

## 12. Out of scope for v1 (single list)

Multi-hop relays; ACP emulation in DHT; WebRTC binding and signaling relay
(extension points only); TURN adapter; Reticulum binding/gateway (§2,
extension point); gossip reputation; MCU port (only no_std-readiness gates
v1); key rotation beyond successor records; blob RPC service (applications
build it over sessions).

## 13. Risks, stated openly

- **quinn + rustls PQ story**: X25519MLKEM768 support depends on the TLS
  provider (aws-lc-rs vs ring); the session layer must allow swapping the
  provider; if ML-DSA certificates are not expressible, binding mode (ii)
  carries native nodes (deliberately deferred decision, not a blocker).
- **DHT is the heaviest v1 component** — the schedule risk sits here;
  Kademlia-lite scope is bounded precisely to keep it reviewable.
- **Composite signature size (3.4 KiB)** shapes the protocol: signatures on
  cold path only; mDNS carries none; MCU budget acknowledged.
- **dcbor crate** (draft-mcnally-deterministic-cbor) — same accepted risk as
  pds; documented there, inherited here.
- **Browser PQ gap**: WebCrypto ML-KEM availability varies; the downgrade
  marker (§3.3) makes it visible instead of silent.
