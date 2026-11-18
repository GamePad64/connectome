# Stream header: named dCBOR channel header on every bi-stream

**Date:** 2026-11-18
**Status:** Approved design (brainstorm 2026-11-18); plan follows.
**Language:** English; conversation owner in Russian.

## 1. What

Every incoming bi-stream's **first frame** becomes a dCBOR array whose
first element names the channel:

```dcbor
["px",  <payload>]       // was [0x50, <payload>]
["dht", <payload>]       // was [0x44, <payload>]
["relay-ctl", <msg>]     // relay control (was tag-less, role-owned)
```

- Channel names: lowercase, kebab-case, **registry in this spec**:
  `px`, `dht`, `relay-ctl` (core). Applications name their own
  (`"mv/..."` style) — no prefix is enforced; the registry only covers
  core.
- Payload is the rest of the same positional array — one dCBOR
  roundtrip replaces the byte+frame split.
- **Framing unchanged**: u32-BE length prefix, 256 KiB cap; the bytes
  under the prefix change meaning.
- **Unknown channel** = named refusal (`["err", "unknown channel: <name>"]`
  for request/response channels) + counter/log. The old silent
  `break` on unknown tag bytes dies with this change.
- First frame not decoding as a dCBOR array with a text head = stream
  closed with a named log (old node or hostile bytes — mixed networks
  unsupported, in-tree consumers re-pin).

## 2. Why (decision record)

The single tag byte was felt as too small a namespace (motivation:
channel-space, not versioning). Options weighed: per-session
capability handshake (rejected — extra RTT, state machine, does not
answer "what is *this* stream"), registry documentation only
(rejected — does not grow). Stream-scoped string headers win: unbounded
namespace, self-documenting wire dumps, named refusals, no extra
round-trip, one deliberate wire break instead of two mechanisms.

## 3. Compatibility

- **Wire break, deliberate** (precedent: announce 9→10). All
  `open_bi` sites (6) and both accept paths change in one commit wave;
  pds and meshveil consume in-tree and re-pin the same day. Old tag
  bytes `0x50`/`0x44` are no longer valid first frames.
- No version negotiation: unknown channel = refuse, never downgrade.
- Relay splice stays byte-copy — headers live on control streams only,
  never inside a spliced bridge's payload.
- Datagrams (meshveil wire, gossip) untouched — they have their own
  framing and never used the tag byte. Session handshake (bind-proof)
  untouched.

## 4. Errors

- Unknown channel: named reply (request/response channels), stream
  closed; counted/logged — the exact mechanism (stats field or log
  line) is plan-level, the spec fixes the *named* refusal's existence.
- Undecodable first frame: named log + close (mixed-network event).
- Payload decode stays the channel handler's existing law
  (`Malformed → empty/err`) — not duplicated here.

## 5. Tests (conventions)

- **Proptest**: header roundtrip for every registry channel; unknown
  name decodes, refusal is named.
- **Mutation-pinned**: (a) `"px"` renamed `"dht"` on the wire → lands
  in the wrong handler and gets the named refusal, never silently
  executes; (b) non-dCBOR first frame → close + log; (c) `["px", ...]`
  on a relay-role session answers through the role demux arm.
- **e2e**: `demux_e2e`, `e2e_dht`, `e2e_px`, relay loopback — updated,
  green; they are the integration proof.
- pds/meshveil transport tests green on the new path-deps.

## 6. Transport law (fixed)

**Peer-plane transport is QUIC, always.** No HTTP/1.1 or h3 between
peers — in any profile, current or alternative implementation. HTTP
(h1/h3) exists only at the infrastructure boundary (dsrv origin and
client), which is where it already lives. A simplified peer
implementation simplifies the *channel set*, never the transport:
QUIC (quinn or equivalent) with the bind-proof handshake is the entry
ticket. This closes the "h3 between peers" question on principle, not
on library maturity — no revisit trigger.

## 7. Scope note for the plan

Touch: `px_wire.rs`, `backends/demux.rs`, `backends/dht.rs`
(`dht_exchange`), `relay_role.rs`, `relayed.rs`, the shared framing
helpers; six test files; pds `pds-net` transport and meshveil if they
frame directly (grep in plan). Open question for the plan to verify:
pds opens its own `open_bi` — does it use the tag byte at all?
