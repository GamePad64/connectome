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

**Workspace gates (verified 2026-10-24):** `cargo test --workspace` **132 passed**;
leaf `no_std` builds; clippy `-D warnings` green.

## Open — next

No open *plan* file. Follow-ups live under **Known gaps** below.

## Done after plan 7

| Item | Landed | Notes |
|---|---|---|
| Relayed arm in `ProfileRuntime::dial` | 2026-11-01 | `dial()` → `DialOutcome::Direct(Box<SessionHandle>) \| Relayed(Box<RelayedPipe>)` (ruling A). Depth-1 relay reach via relay's own announce (`dial_relay_directly`, no nested relay/punch); candidates from `announce.relays`; relay-session failures demote the relay's source, bridge denials try the next relay. No PeerUp/session-table entry for the relayed target — gossip PeerSource stays QUIC-only. IPC `dial` reply carries `via: "direct"\|"relay"`. Tests: relayed fallthrough (zero-address target) + target-demote-not-relay. |

## Known gaps (not full plans yet)

Ordered by how much they block real multi-machine use:

1. **DHT iterative routing** over session streams (codecs exist; no k-bucket maintenance in daemon)
2. **dsrv server mode** as a long-running daemon role
3. **Shared endpoint + cert resolver** (spec §6.1; v1 trade = one endpoint per profile)
4. **Multi-profile gossip publish** (daemon signs with first profile only)
5. **Successor records** (spec §3.5)
6. **WebTransport / browser path** (spec §2, feature-gated post-v1)
7. **Cross-compile CI** with aws-lc toolchains (`platforms.md`)
8. **Windows named-pipe accept** packaging
9. **Relay throughput benchmark** (spec §10)
10. **Dial latency on filtered paths**: direct connect waits the full QUIC handshake timeout (~30 s) per unreachable address before the relayed arm (quinn default `max_idle_timeout`); ICMP-unreachable does not fail fast. Product dial UX wants a per-attempt deadline. (Surfaced by the relayed-arm tests; loopback-refused addresses fail fast, blackholes do not.)
11. Spec §12 list remains out of scope: multi-hop, ACP, WebRTC, TURN, Reticulum, MCU bring-up, blob RPC, reputation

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
