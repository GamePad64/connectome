# Connectome — plan status (2026-10-24)

Living checklist against
`docs/superpowers/specs/2026-10-15-connectome-v1-design.md`.
Historical plan files keep checked boxes for audit; **this file is the
source of truth for what is still open.**

## Done

| Plan | Landed | Notes |
|---|---|---|
| 1 crypto + frame | ~2026-10-18 | no_std gates green |
| 2 session | ~2026-10-18 | bind, punch, e2e, verifier-pin |
| 3 discovery | ~2026-10-20 | announce, cache, mDNS, PX codec, dsrv codec, DHT-lite codec |
| 4 gossip + relay | ~2026-10-20 | topics/events/dedup/fanout; control/bridge/policy; AEAD `secure` (711269a) |
| 5 node + daemon + ffi | ~2026-10-20 | profiles, bus, IPC, ctl, C ABI; post-close: accept, gossip ingest, publish queue, mDNS poll, graceful cache persist |
| 6 portability | ~2026-10-20 | seed tiers, IPC UDS + named-pipe slot, `platforms.md` |
| PeerDown + demote | 2026-10-23 | `029391c` |
| mDNS → cache | 2026-10-23 | `07fc373` Option A |
| GOST profile | feature | behind `gost`; post-v1 enablement per spec §11.1 |
| **7 dial + wiring** | 2026-10-24 | `d093921` dial; `0049bd1` dial_via; `4832439` relay role; `b147b5f` PX; `bc52b27` IPC dial/announce |
| **8 discovery runtime** | 2026-11-09 | `1915866` dsrv pure core; `be4a3bc` h3 origin; `620745c` HTTP/1.1 origin; `1f4327b` DsrvClient; `b629c61` runtime skeleton; `f586189` publisher; `ab33485` mDNS+PX backends; `9a82871` FIND_NODE; `f4a6dd4` DHT overlay; `592c8fa` NAT driver; `6776c30` IPC + attach client; `97e5cde` connectomed thin shell; `39b0a32` final-review fixes. New crates `connectome-runtime` (embed/attach/auto, mDNS+PX+DHT+NAT+publish backends, one stop word, cache persistence) + `connectome-dsrv` (verify-before-store contract core, h3 + HTTP/1.1 origins, hclient client); connectomed thin shell (`[discovery]` config, origin role, ad-hoc announce/mDNS/PX blocks deleted) |

| **9 realms** | 2026-11-18 | `761e916`..`05c4b52` Announce.realms wire break (10-element), cache realm index, realm STORE (TAG 5), `RuntimeConfig.realms`, joiner-by-realm e2e; review fixes: sibling-eviction listing, unsigned-claims strip |
| **10 families** | 2026-11-20 | `8ea93fd`..`e97248b` cite profile table + `FamilyTag` + `encoded_len` (table = only length authority); `required_entries(family)`; GOST R 34.10-2012-256 keys/signatures (RFC 7091, paramSetA, `crypto-bigint`) + `"gost1"` seedfile (feature `gost`); `CryptoId::Gost2012` + bind-proof family dispatch (enclave refusals, mutation-pinned); Announce v3 (11-element, family-tagged pubkey, bind_check at decode); dsrv path keys table-driven. **Spec arithmetic correction**: Gost2012 cite = 36 B / 72 hex (TLS 0xC103 zigzag = 3-byte varint), not the table's 34/68 |
| **11 standards crypto** | 2026-12-07 | Identity crypto moved to standards end-to-end (spec `2026-12-07-standards-crypto-migration-design.md`): signatures per RFC 10073 (`id-MLDSA65-Ed25519-SHA512`, OID 1.3.6.1.5.5.7.6.48, M' = Prefix‖Label‖len(ctx)‖ctx‖SHA512(M), 3373-byte sig, both halves mandatory) with Appendix E KATs vendored; identity file = PKCS#8 OneAsymmetricKey (PEM `PRIVATE KEY`, `privateKey = mldsaSeed‖edSeed`), CTMSEED1 removed with no read path; crypto-ID = cite over SHA-256 of the composite SPKI DER (wire size unchanged: 34 B / 68 hex / 55 base32 — only the preimage changed); session certs = RFC 10073 composite self-signed X.509 (rcgen/x509-cert dropped from identity path); composite TLS signer (`SignatureScheme::Unknown(0xFE00)` = RFC 8446 §E.8 private-use, never matched for meaning) + verifiers verify CertificateVerify content directly; bind proofs re-signed in the RFC form. **Wire break by design**: old seed files / proofs / announces do not load. Open: pds/meshveil consume connectome-crypto — rebuild both workspaces; pds `KeyId` alignment is a separate spec |

**Workspace gates (verified 2026-11-20):** default `cargo test --workspace` **302 passed**;
gost suites (`--features …/gost` across crypto/session/discovery) **123 passed**;
leaf `no_std` builds; clippy `-D warnings` green in both feature modes.

## Open — next

**Spec approved 2026-11-16:** realms (`docs/superpowers/specs/2026-11-16-realm-design.md`) —
self-claimed `Announce.realms` (wire break), realm = gossip topic, DHT
realm-index, meshveil consumption (NetConfig v4, `--at` retires).
**Plan 9 landed 2026-11-18** (`761e916`..`05c4b52`): announce wire break,
cache realm index, realm STORE verb (TAG 5, policy-gated), FIND_VALUE/dsrv
realm serving, `RuntimeConfig.realms`, e2e joiner-by-realm. Remaining:
meshveil consumption plan (`../meshveil/docs/superpowers/plans/2026-11-18-realm-consumption.md`) — written, not implemented. (Named "subnets" in the
first draft; renamed to realms 2026-11-17 — "subnet" collides with
`SubnetPolicy` and meshveil `prefixes`, "swarm" is reserved for a future
swarm-AI idea.)

## Done after plan 7

| Item | Landed | Notes |
|---|---|---|
| Relayed arm in `ProfileRuntime::dial` | 2026-11-01 | `dial()` → `DialOutcome::Direct(Box<SessionHandle>) \| Relayed(Box<RelayedPipe>)` (ruling A). Depth-1 relay reach via relay's own announce (`dial_relay_directly`, no nested relay/punch); candidates from `announce.relays`; relay-session failures demote the relay's source, bridge denials try the next relay. No PeerUp/session-table entry for the relayed target — gossip PeerSource stays QUIC-only. IPC `dial` reply carries `via: "direct"\|"relay"`. Tests: relayed fallthrough (zero-address target) + target-demote-not-relay. |
| connectome-client v1 (embedded library) | 2026-12-08 | spec 2026-12-06, Q1 message API + Q3/D4 `.key` identity file workspace-wide decided 2026-12-08; RuntimePeers moved to node; Peer message API (256KiB framing, tag 0xC1, per-session accept loop demux with gossip) — e2e roundtrip via counter-dials (v1 has no inbound Peer handles); pins mutation-proven (Task 7) |
| Mesh transport law: a seat must answer or die | 2026-11-14 | `mesh_transport_config`: keep-alive 5 s (unchanged) + idle ceiling **10 s** (was 60 s). The generous ceiling let a dead peer's seat occupy its slot for a full minute — every fresh dial in that window finished its bind proof, lost the one-seat race, and died (`io: connection lost`), and frames routed into the corpse dropped. Live sessions never trip the ceiling: their keep-alive ACKs reset the timer. Shared by pds (`pds-net` Link) and meshveil — one law for both roles. Pin: `mesh_idle_ceiling_is_tight`, mutation-proven (60 s mutant fails). Surfaced by the meshveil netns smoke's ping 0/5. | `91e6713` |

## Known gaps (not full plans yet)

Ordered by how much they block real multi-machine use:

~~1. Shared endpoint + cert resolver~~ — landed 2026-11-27 (`eeddf5d..2631fd7`, spec `2026-11-25-shared-endpoint-design.md`, plan `2026-11-25-shared-endpoint.md`): SNI wire form `<34hex>.<34hex>.c` (`sni_for`/`id_from_sni`, ECH-ready), fail-closed `SharedCertResolver` (unknown/unpinned SNI aborts the handshake), `SharedEndpoint` — one socket, one accept loop; the served profile comes from quinn's handshake_data SNI (the bind-proof names the PEER, never the profile), connectomed binds always shared (one port for N profiles). SNI plaintext trade named in spec §3; ECH follow-up below.
~~2. Multi-profile gossip publish~~ — landed 2026-11-22 (one GossipHandle per profile; publish routes to the named profile and signs with its key).
3. **Successor records** (spec §3.5)
4. **ECH (Encrypted Client Hello) for the shared endpoint's SNI** — gated on upstream: rustls ECH (open issue, HPKE groundwork done), quinn ECH plumbing (open tracker, low priority), plus an ECHConfig distribution design in discovery (no DNS zones in P2P; announces would carry HPKE keys + rotation). The shared-endpoint spec (2026-11-25) leaves the wire form ECH-ready (sni_for/id_from_sni are the only format-aware pair).
5. **WebTransport / browser path** (spec §2, feature-gated post-v1)
6. **Cross-compile CI** with aws-lc toolchains (`platforms.md`)
7. **Windows named-pipe accept** packaging
8. ~~Relay throughput benchmark~~ **landed 2026-11-19** (`aae1dc2`, `benches/throughput.rs`: direct ~247 MiB/s, relayed ~74 MiB/s loopback)
~~8. Dial latency on filtered paths~~ — landed 2026-11-22 (`session::DIAL_ATTEMPT_DEADLINE` 5 s per address; a blackhole attempt fails ~5 s, below the 10 s idle timeout; pinned by the smoke blackhole test).
9. Spec §12 list remains out of scope: multi-hop, ACP, WebRTC, TURN, Reticulum, MCU bring-up, blob RPC, reputation

Landed 2026-11-09 with the discovery runtime (plan 8): DHT iterative
routing (k-buckets over session streams, leaf mode) and dsrv server
mode (embedded origin, `h3`/`http1` transports) — former gaps 1–2.

Follow-ups the discovery spec §13 names (own specs/plans, not scoped
here): meshveil consumption (discovery distributes doors; `peers.conf`
and `--at` retire to bootstrap-only), gossip-announce push
distribution, STUN server-reflexive addresses (**landed 2026-11-23**,
`7c30619`: RFC 8489 subset — Binding Request/Response, XOR-MAPPED v4,
`RuntimeConfig.stun_servers`, probe task joins the tracker like the
NAT driver; no MESSAGE-INTEGRITY — SR is a hint, the pin decides),
`connectome-door:`
unified invite format, AF_UNIX on Windows once std stabilizes (the
moved transport seam makes it mechanical), topic keyspace via DHT,
ESP32-C6 memory spike, GOST crypto-ID profile, UPnP driver-level e2e
stub. hclient test-suite gaps the dsrv client surfaced are reported
upstream, not patched here.

## Crate map vs reality

```
connectome-crypto     ✅
connectome-frame      ✅
connectome-session    ✅  (connect/accept/punch/e2e)
connectome-discovery  ✅  codecs + cache + mDNS; Facade not driven by daemon
connectome-gossip     ✅  handle used by daemon (default profile)
connectome-relay      ✅  control/bridge/secure + dial_via
connectome-node       ✅  accept/PeerDown/demote/dial/PX/relay_role
connectomed           ✅  IPC dial/announce, PX tick, optional relay role
connectome-ffi        ✅  embed profile + poll (no dial export yet)
```

## How to extend

1. Prefer a small dated plan under `docs/superpowers/plans/` over growing
   an unbounded backlog.
2. Mark DONE with commit hash in the plan header when merged; update this
   STATUS table in the same commit.
3. Spec changes go to the design doc first; plans argue from the spec.
