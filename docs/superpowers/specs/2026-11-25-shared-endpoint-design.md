# Shared endpoint + cert resolver (spec)

**Date:** 2026-11-25
**Status:** draft for owner review
**Parent:** connectome v1 design §6.1 ("Endpoint is shared, Node is
per-profile"); STATUS gap №1. Closes the v1 trade "one endpoint per
profile" (`ProfileRuntime::bind` per profile).

## 1. Problem

`ProfileRuntime::bind` gives every profile its own QUIC endpoint and
UDP socket. A daemon hosting N profiles binds N ports, announces N
doors, and cannot run with a fixed `listen_port` (the second profile's
bind fails with "address already in use"). Spec §6.1 always meant one
socket per machine with a server cert resolver choosing the profile by
the ClientHello.

## 2. Scope ruling (owner, 2026-11-25)

The consumer is **multi-profile connectomed**: one daemon, several
profiles, one UDP port. External hosts (meshveil, pds standalone)
keep `ProfileRuntime::bind` unchanged in this work — they gain the
shared path automatically in a follow-up when they adopt it.

## 3. Approach (owner picked A — SNI routing)

One `quinn::Endpoint`; the target profile's crypto-ID rides the TLS
**ServerName**; a custom `ResolvesServerCert` resolves the profile's
certificate. This is the only approach compatible with the existing
verifier-pin law: the client's TLS verifier refuses any certificate
except the dialed profile's, so the resolver's choice is cryptographically
checked by the client on every handshake — no trust added.

**Named trade — SNI is plaintext.** The QUIC Initial (client's SNI
included) is visible to a path observer, so the *target profile's
crypto-ID* leaks at connect time (today it is hidden until the
bind-proof). PRINCIPLES list anonymity as a non-goal and discovery
announces already publish profile crypto-IDs publicly; the trade is
accepted for this plan (owner review 2026-11-26). The bind-proof
still proves identity ownership end-to-end.

**ECH follow-up (named, not this plan).** Encrypted Client Hello
would hide the inner SNI entirely. Today it has no production path in
this stack: rustls has no official ECH (open issue, HPKE groundwork
landed; GREASE experimental), quinn exposes no ECH plumbing (open
tracker, low priority), and QUIC Retry's key-share regeneration has
known ECH interop pitfalls (quic-go burned on it). Beyond upstream,
ECH needs an ECHConfig distribution design in discovery (no DNS zones
in a P2P mesh — announces would carry the HPKE keys and their
rotation). The wire form here is built so ECH slots in without
redesign: `sni_for`/`id_from_sni` are the only format-aware pair;
ECH would simply encrypt the same inner SNI. Tracked as a STATUS gap
behind this one.

## 4. Wire form: SNI encoding

A crypto-ID displays as 68 lowercase hex chars — too long for one DNS
label (63 max). SNI form:

    <34hex>.<34hex>.c

Three labels (34+1, 34+1, 1 chars — all ≤ 63), all lowercase hex plus
the fixed `.c` suffix marking a connectome target. Helpers in
`connectome-session`:

- `pub fn sni_for(id: &HashCite) -> String` — split into two 34-char
  labels + `.c`.
- `fn id_from_sni(sni: Option<&str>) -> Option<HashCite>` — strip
  `.c`, rejoin, `HashCite::from_hex`; `None` for anything else.

Dial sites change their server name: `session::connect` and
`punch::connect_with` pass `&sni_for(&dialed_id)` instead of
`"connectome"`. The unpinned `alpn_client_config` keeps `"connectome"`
(see §7).

## 5. TLS layer: the resolver

New in `connectome-node` (session stays one-cert):

    pub struct SharedCertResolver { /* profile_id_hex → Arc<CertifiedKey> */ }
    impl ResolvesServerCert for SharedCertResolver {
        fn resolve(&self, ch: ClientHello) -> Option<Arc<CertifiedKey>> {
            let id = id_from_sni(ch.server_name())?;
            self.by_id.get(&id.to_string()).cloned()
        }
    }

    pub fn shared_server_config(
        profiles: &[(HashCite, CompositeSecretKey)],
    ) -> quinn::ServerConfig

Each profile's `CertifiedKey` is built once (same `cert::self_signed`
path as today) and cached in the map. **Fail-closed law:** missing or
non-connectome SNI → `resolve` returns `None` → handshake aborts. A
quiet default certificate would let pin-less clients complete a
handshake against the wrong profile; the pin-less path must fail named
instead. The client with a pin would reject a wrong cert anyway
(verifier-pin), but only the pin-less path could *pass* on a default —
so the default is refused outright.

## 6. SharedEndpoint and the ownership law

New `connectome_node::endpoint::SharedEndpoint`:

    pub fn bind(profiles: Vec<Profile>, port: u16)
        -> std::io::Result<(SharedEndpoint, Vec<Arc<ProfileRuntime>>)>;

One `quinn::Endpoint` with `shared_server_config`; each
`ProfileRuntime` is constructed through a new private-side constructor
`with_endpoint(endpoint.clone(), profile)` that **injects** the shared
endpoint — `endpoint()` (dial path), `local_addr()`, session table,
policy machinery are untouched, so `Runtime::build(cfg, rt)` per
profile works exactly as before.

**One accept loop** (`SharedEndpoint::spawn_accept_loop(bus)`),
replacing the daemon's per-profile loops:

- The accept loop needs the right profile's secret for the proof
  reply, and quinn exposes no post-handshake SNI accessor — none is
  needed: the **claimed id from the bind-proof** names the profile.
  The law holds by construction: the dialing client verifier-pins the
  SNI-named profile's certificate, so a server proof signed by any
  other profile's key would fail the client's handshake first.
  `session::accept` is extended with the profile map (or the loop
  tries `profile_by_id(claimed)` before replying its proof); claimed
  id ∉ profiles → named refusal. Attempted substitution cannot even
  complete a handshake — the resolver chose the SNI-named cert and
  the client pinned it.
- `session_up` + `PeerUp` publish on the *profile's* runtime; the
  daemon's bus is shared as today.

`ProfileRuntime::bind` (one profile, own socket) stays for embedded
hosts and tests — unchanged behavior, same tests.

## 7. Daemon wiring

`connectomed::build_discovery`: bind **always** through
`SharedEndpoint` (one code path — no per-profile/shared mode switch),
even for a single profile; port conflicts between profiles disappear
by construction. `main.rs` spawns one accept loop instead of
`for (_, rt) in &runtimes { rt.spawn_accept_loop(&bus) }`. Announces
for all profiles now carry one door address — the machine has one
discoverable socket (the point of gap №1).

## 8. Degradation

| Input | Behavior |
|---|---|
| SNI names an unknown profile | Handshake aborts (resolve → None) |
| SNI absent / `"connectome"` (unpinned client) | Handshake aborts (fail-closed) |
| Proof's claimed id ≠ SNI-named profile | Client's verifier-pin aborts the handshake first (wrong cert); accept-side map lookup refuses as backstop |
| Old peer dialing `"connectome"` at a shared server | Handshake aborts — wire-visible behavior change; peers upgrade together (same repo, no cross-version contract) |
| One profile configured | Same shared path (one entry in the resolver) |

## 9. Tests (conventions)

- `connectome-session`: `sni_for`/`id_from_sni` roundtrip over random
  cites; label length law (every label ≤ 63, lowercase hex + `.c`).
- `connectome-node`: two profiles over one `SharedEndpoint` — dial
  profile X lands in X's session table, dial Y in Y's; unknown-SNI
  handshake fails; a profile secret replying to a connection SNI-named
  for another profile cannot complete the handshake (mutation pin:
  removing the pin-verify or the resolver map lookup must fail the
  test); unpinned `"connectome"` client refused.
- `connectomed`: config with two profiles — one bound port, both
  profiles dial-able, announce carries one door.
- Existing suites (bind path, punch, relay, benches) must pass
  unchanged — `ProfileRuntime::bind` is untouched.

## 10. Out of scope

- WebTransport / browser path (gap 4; identity is app-level there).
- meshveil / pds standalone adoption of `SharedEndpoint` (follow-up;
  they currently bind one endpoint per process, which is not a
  multi-profile problem).
- Cert rotation / successor records (gap 3) — the resolver map is
  rebuilt at daemon start; hot-swap is a later concern.
- Hiding SNI (ECH) in this plan — no upstream path (rustls/quinn);
  named follow-up in §3.
