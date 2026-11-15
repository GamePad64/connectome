# Connectome Plan 2/5 — connectome-session


> **Status:** DONE — closed 2026-10-18.
> **Landed:** main @ plan 2 complete: session green under all gates.
> Checkboxes below are historical (kept for audit); do not re-execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Authenticated sessions: QUIC (quinn + rustls) endpoint with hybrid PQ key agreement, two identity-binding modes (TLS verifier-pin / app-level proof with transcript-hash anti-replay), and the relayed-mode in-band E2E handshake (HPKE X25519+ML-KEM-768) behind a `connectome/1` ALPN — all driven through a `Transport`-shaped surface that plans 3–5 consume.

**Architecture:** One new crate, `connectome-session`, on top of the landed `connectome-crypto`/`connectome-frame` (main @ `0d92cea`). Design center: **all direct-session KEM work stays inside TLS** (spec §3.3) — the crate owns identity *binding*, not key agreement. The single exception is the relayed-mode E2E handshake, which runs HPKE in-band over a spliced pipe and is the only consumer of the `e2e` feature (`ml-kem` dependency). Every wire artifact this crate emits (bind proofs, E2E handshake messages) is dCBOR (cold path, spec §7.0).

**Tech Stack:** quinn 0.14 (check latest 0.14.x on crates.io at execution time), rustls 0.23 with `aws-lc-rs` (X25519MLKEM768 group `4588`, RFC 10024), `ml-kem` 0.2 (behind `e2e` feature), `hpke` 0.11 or hand-rolled HPKE-DECAP over `ml_kem`+`x25519-dalek` (see Task 5 ruling), `dcbor` 0.25, existing workspace crates.

**Spec:** `docs/superpowers/specs/2026-10-15-connectome-v1-design.md` (§2 transport matrix, §3.3 session keys + relayed exception, §3.4 binding modes, §3.6 announce cert hash, §7.0 hot/cold rule, §9 auth errors, §10 testing). Plan 2 of 5; plans 3–5: discovery / gossip+relay / node+daemon+ffi.

**Plan sequence context:** Plans 3–5 consume exactly the `Produces` interfaces below. The `SessionHandle` stream surface and `NodeEvent::PeerUp/PeerDown` naming freeze here.

## Global Constraints

- Edition 2024, `rust-version = "1.99"`, MIT, resolver "3" (workspace already set).
- New crate `crates/connectome-session`; members list gains it. std/tokio crate (NOT no_std — sits above the boundary).
- ALPN bytes `b"connectome/1"` from `connectome_frame::ALPN`; PROTOCOL_VERSION = 1. Never redefine.
- Binding mode (i) pin: certificate's SPKI must embed the composite public key whose SHA-256 crypto-ID equals the dialed one. Mode (ii) proof message: dCBOR, domain `connectome-bind-v1`, covers transcript hash + crypto-ID; anti-replay = transcript binding (no timestamps, no windows).
- All dCBOR messages: `dcbor` crate canonical encoding; byte strings for hashes/keys/signatures (SignatureList travels as one byte string via its `encode`).
- Error taxonomy: reuse `connectome_frame::WireError`-style hard errors; auth failures are `AUTH` class — fatal, no retry (spec §9). Crate-local `SessionError` enum wrapping them.
- Tests ≥ code; proptest on every parser (bind proof, E2E messages); golden vector for the bind proof after first capture; tokio::test for endpoint pairs; no network beyond loopback in tests.
- English throughout; commits in English.

## Review Focus

1. **Verifier must reject a cert whose embedded key hashes to a DIFFERENT crypto-ID than dialed** — not just malformed certs (Task 2).
2. **Bind proof replay across sessions must fail**: proof captured from session A replayed as first frame on session B ⇒ rejected (transcript hash mismatch) (Task 3).
3. **E2E handshake responder must reject a tampered ciphertext** (AEAD/KEM failure ⇒ handshake abort, never proceed with derived keys) (Task 5).
4. **Unknown dCBOR field in bind proof ⇒ hard error**, not ignore (spec §7.2) (Task 3).
5. **Session stream frames carry no platform-dependent bytes** — golden bytes identical across runs (Task 3 golden).

---

### Task 1: Crate scaffold + TLS provider wiring (PQ group check)

**Files:**
- Create: `crates/connectome-session/Cargo.toml`, `crates/connectome-session/src/lib.rs`, `crates/connectome-session/src/tls.rs`
- Modify: workspace `Cargo.toml` (members + workspace.dependencies: quinn, rustls, tokio features if missing)
- Test: `crates/connectome-session/tests/pq_group.rs`

**Interfaces:**
- Consumes: workspace as at `0d92cea`.
- Produces: crate compiling with quinn+rustls; `tls::provider_ready() -> bool` (true iff default provider supports TLS group 4588 X25519MLKEM768); a loopback QUIC pair helper `tls::loopback_pair() -> (quinn::Endpoint, quinn::Endpoint)` used by all later tests.

- [x] **Step 1: Write failing test** — `pq_group.rs`:

```rust
#[test]
fn default_provider_negotiates_x25519mlkem768() {
    // The spec's PQ story (§3.3) rests on the TLS stack offering the hybrid
    // group. If aws-lc-rs loses it on a dependency bump, this fails first.
    assert!(connectome_session::tls::provider_ready());
}
```

- [x] **Step 2: Run to verify fail** (`cargo test -p connectome-session` — crate missing).
- [x] **Step 3: Implement** — manifest (deps: quinn, rustls = { features = ["aws-lc-rs"] }, tokio, connectome-crypto, connectome-frame, connectome-session-local dcbor; features: `e2e = ["dep:ml-kem"]`, `default = ["e2e"]` — e2e default-on, MCU-grade builds may strip), `tls.rs` with provider install (`rustls::crypto::aws_lc_rs::default_provider().install_default()` once via `std::sync::Once`), `provider_ready()` probing `rustls::crypto::aws_lc_rs::ALL_KX_GROUPS` for name `"X25519MLKEM768"`, and `loopback_pair()` (two quinn Endpoints on 127.0.0.1:0 bound to each other, ALPN `connectome/1`).
- [x] **Step 4: Green** — test passes; `cargo build` clean; clippy clean.
- [x] **Step 5: Commit** — "session: crate scaffold, aws-lc-rs provider, X25519MLKEM768 probe".

### Task 2: Composite certificate + verifier-pin (binding mode i)

**Files:**
- Create: `crates/connectome-session/src/cert.rs`, `crates/connectome-session/src/verifier.rs`
- Test: `crates/connectome-session/tests/verifier_pin.rs`

**Interfaces:**
- Consumes: `connectome_crypto::signature::{CompositePublicKey, CompositeSecretKey}`, `connectome_crypto::cryptoid::crypto_id`.
- Produces:
  - `cert::self_signed(secret: &CompositeSecretKey, hours: u32) -> rustls::sign::CertifiedKey` — X.509 self-signed cert carrying BOTH keys: Ed25519 as the SPKI algorithm (`id-Ed25519`), ML-DSA-65 pk embedded in a DER extension under a private OID arc documented as connectome-only (`1.3.6.1.4.1.<owner-pen>-connectome-mldsa65-v1` placeholder: `2.5.0.0.1` is NOT valid; use `1.3.6.1.4.1.57349.1` — IANA PEN 57349 placeholder pending owner's PEN; ruling: if PEN lookup at execution fails, keep the constant in one place `cert::MLDSA_EXT_OID` and note it).
  - `cert::embedded_key(cert_der: &[u8]) -> Result<CompositePublicKey, SessionError>` — extracts both halves (SPKI parse + extension parse; use `x509-cert` 0.17 crate).
  - `verifier::ConnectomeServerCertVerifier` / `ConnectomeClientCertVerifier` — rustls `ServerCertVerifier`/`ClientCertVerifier` impls whose `verify_*` compute `crypto_id(embedded_key)`, compare against the SNI-less pin passed at construction (client: dialed crypto-ID; server: accept any then check against session layer's expected peer set via a `Pin` callback trait), plus expiry and self-signature checks.
  - `SessionError` enum: `Tls(rustls::Error)`, `Auth`, `Bind`, `Codec(connectome_crypto::registry::CodecError)`, `Io(std::io::Error)`, `Protocol`.

- [x] **Step 1: failing tests** — (a) embedded_key roundtrips a generated cert; (b) **Review Focus 1**: verifier rejects a cert whose key hashes to a different crypto-ID (generate two keys, dial A's ID with B's cert → `Err(Auth)`); (c) expired cert rejected; (d) wrong self-signature rejected.
- [x] **Step 2: run red**; **Step 3: implement** cert.rs (use `rcgen` 0.14 for CSR-free self-signed with custom extension + `x509-cert` for parse; sign the TBS with the Ed25519 half via rcgen's external-key API — ML-DSA signs nothing in mode (i), the OID extension is the PQ *identity* carrier, the TLS transcript still gets PQ KEM from the group) — this is the mode-(i) trade, document it in cert.rs module docs; verifier.rs implementing the two rustls traits.
- [x] **Step 4: green**; **Step 5: commit** — "session: composite self-signed certs + verifier-pin (binding mode i)".

### Task 3: App-level bind proof (binding mode ii) + session stream

**Files:**
- Create: `crates/connectome-session/src/bind.rs`, `crates/connectome-session/src/session.rs`
- Test: `crates/connectome-session/tests/bind_proof.rs`, `tests/session_stream.rs`

**Interfaces:**
- Consumes: Task 1 pair, Task 2 verifiers (optional path), crypto crate signing.
- Produces:
  - `bind::prove(secret: &CompositeSecretKey, transcript_hash: &[u8; 32]) -> Vec<u8>` — dCBOR map `{1: domain "connectome-bind-v1", 2: transcript_hash bstr, 3: crypto-ID wire triple bstr, 4: SignatureList bstr}` encoded canonically; unknown-field rejection on parse (spec §7.2).
  - `bind::verify(proof: &[u8], expected_id: &HashCite, transcript_hash: &[u8; 32]) -> Result<(), SessionError>` — every field present, no extras, signature over domain‖transcript‖id must verify against the key the crypto-ID names.
  - `session::SessionHandle { peer: CryptoId, open_stream(&self) -> impl Future<bi stream>, datagrams: mpsc, events: watch }` — the plan-3+ surface. `session::connect(endpoint, dialed_id, addrs) -> SessionHandle`; `session::accept(incoming, expected: Option<&CryptoId>) -> SessionHandle`. Transcript hash = quinn `Connection::export_keying_material`-derived 32 bytes (label `connectome-bind-v1`) — binding to TLS session without parsing handshakes.
  - Replay rejection: accepting side caches `(peer_id, transcript_hash)` seen proofs for process lifetime (a HashSet); a second bind with same transcript on a NEW session fails because the new session's exported bytes differ — and an actual replayed frame fails signature-over-transcript. Test pins both.

- [x] **Step 1: failing tests** — prove/verify roundtrip; **Review Focus 2** (proof from session A replayed on session B ⇒ Err); **Review Focus 4** (unknown dCBOR key ⇒ Err, never ignored); tampered transcript ⇒ Err; wrong signer key ⇒ Err.
- [x] **Step 2: red**; **Step 3: implement** bind.rs (dcbor encode/decode strict: walk map, reject unknown labels), session.rs (connect: dial with verifier-pin verifier OR trust-on-session + bind; accept: alpn check, await first stream, read proof, verify, replay-cache insert, then spawn datagram forwarder; SessionHandle with tokio mpsc/watch).
- [x] **Step 4: green + golden** — capture first bind proof bytes to `tests/vectors/bind-proof.hex`, golden test asserts byte-stability (**Review Focus 5**).
- [x] **Step 5: commit** — "session: bind proof (mode ii) + SessionHandle stream surface".

### Task 4: NAT traversal — UDP hole punching

**Files:**
- Create: `crates/connectome-session/src/punch.rs`
- Test: `crates/connectome-session/tests/hole_punch.rs`

**Interfaces:**
- Consumes: Task 1 endpoints.
- Produces: `punch::holes(addr_sets: local-candidate exchange callback) -> punched pair` — implement the classic synchronized-punch handshake: both sides exchange (via a caller-provided closure — the *address exchange* is discovery's job, plan 3; here only the mechanism) their observed 4-tuples, then race sends to all remote candidates while polling local socket for the peer's source; success = first authenticated QUIC handshake completing over the punched path. Retry schedule: 8 attempts, 250ms±jitter. Failure ⇒ `SessionError::Protocol` with reason string; caller falls back to relay (plan 4).

- [x] **Step 1: failing test** — two Endpoints behind simulated distinct local addresses on loopback (bind two 127.0.0.1 ports, exchange candidates through the closure, assert a session completes WITHOUT either side dialing the other's original listen address directly).
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green** (loopback hole-punch is trivially fast — assert the mechanism, not timing); **Step 5: commit** — "session: UDP hole punch mechanism (candidate exchange callback)".

### Task 5: Relayed-mode in-band E2E handshake (`e2e` feature)

**Files:**
- Create: `crates/connectome-session/src/e2e.rs`
- Test: `crates/connectome-session/tests/e2e_handshake.rs`

**Interfaces:**
- Consumes: crypto `e2e` primitives (hpke-style); `connectome_frame::header` for framing the handshake bytes over the spliced pipe.
- Produces: `e2e::initiate(pipe: &mut BiPipe, peer_id: &CryptoId) -> (E2eKeys, Vec<u8> /*first frame bytes*/)` and `e2e::respond(pipe: &mut BiPipe, self_secret: &CompositeSecretKey) -> Result<E2eKeys, SessionError>`; `E2eKeys { send: ChaCha20Poly1305Key, recv: ChaCha20Poly1305Key }`. Message form (dCBOR, cold path — one-shot): `{1: ephemeral X25519 pk, 2: KEM ciphertext (ML-KEM-768 encaps to peer's static pk if present in peer's announce, else X25519-only flagged downgrade per spec §3.3), 3: SignatureList over transcript}`. AEAD: XChaCha20-Poly1305, keys HKDF-SHA256 over shared secret ‖ transcript.

- [x] **RULING NEEDED AT EXECUTION TIME (pre-approved decision rule):** prefer `hpke` 0.11 crate with `X25519` KEM + `XChaCha20Poly1305`; if its ML-KEM story is absent, do dual-KEM manually: X25519 DH shared secret + ML-KEM-768 `encapsulate/decapsulate` shared secret, concatenate, HKDF — cite both algorithms in the handshake's algorithm field as HPKE registry ids (X25519 DHKEM `0x0020`, ML-KEM-768 `0x0041`; if X-Wing 0x647A is usable via hpke crate directly, prefer it). Pick ONE, document in e2e.rs module docs, proceed — this is a transcription decision, not architectural.
- [x] **Step 1: failing tests** — happy path (initiate/respond derive identical keys); **Review Focus 3** (tamper ciphertext byte ⇒ responder Err, keys never materialize); wrong signer ⇒ Err; downgrade-flag test (peer pk absent ⇒ classical-only flag set, visible in E2eKeys).
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green**; **Step 5: commit** — "session: relayed-mode in-band E2E handshake (dual-KEM, downgrade-flagged)".

### Task 6: Gates + integration smoke + README update

**Files:**
- Modify: workspace README crate table (add session row)
- Test: full-suite green

- [x] **Step 1:** `cargo test` (workspace, expect ~50+ green), both no_std leaf gates still pass, clippy -D warnings, fmt clean.
- [x] **Step 2:** smoke test `tests/smoke.rs`: two nodes, verifier-pin path AND bind-proof path both complete an end-to-end session on loopback with a 1 MiB bidirectional stream + datagram exchange. This is the plan's "done" demo.
- [x] **Step 3:** README row update; **Step 4:** commit — "plan 2 complete: session green under all gates".

## Out of this plan

Discovery/candidate sourcing (plan 3); relay data-plane splicing (plan 4); daemon multi-profile endpoint sharing (plan 5); WebTransport binding (post-plan-5 feature); session resumption/0-RTT (v2, explicitly out of v1 scope).
