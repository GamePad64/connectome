# Connectome principles

Canonical English rendering of `PRINCIPLES.md` (Russian original kept
alongside as `PRINCIPLES.ru.md`; the Russian file at the workspace root
is the source of truth — this translation follows it, and any conflict
resolves to the Russian text).

These are the goals the stack is built against. Every new design is
checked against them; the audit of the current state lives in this
file's companion section ("Audit") and in each repo's STATUS.md.

## Goals

1. **Universal connectivity.** Any compatible node can reach any other
   without barriers such as NAT.
2. **Independence from central infrastructure.** The absence of
   infrastructure is impossible — the Internet itself is
   infrastructure — but it can be made:
   1. **Open**, using only open standards and technologies.
   2. **Free** of charge: no property requirement for use. Licenses,
      special hardware, and closed vendor solutions are permitted but
      never *required* to build a fully functional deployment.
   3. **Multi-tenant**: infrastructure must not be under the control of
      a single body.
   4. **Easy to use**: a mid-level engineer with no special experience
      must be able to deploy it.
3. **Independence from topology.** IP, as a protocol family, depends on
   the network's topology through its routing model: addresses (and
   prefixes) are allocated in advance by a dedicated authority (IANA
   globally, RIRs regionally); organizations are assigned AS numbers,
   then IP address blocks; the global routing table (BGP Full View) is
   built from those. We move the address-allocation obligation from the
   central authority to the user's own device — thanks to asymmetric
   cryptography the device can prove ownership of its address.
4. **Cryptographic algorithm neutrality.** Algorithms age as
   computational power grows: quantum computers, or progress on P vs
   NP, may render current algorithms obsolete, and classical
   cryptanalysis may find breaks. The ideal example is TLS, which can
   negotiate algorithms and update across versions without a major
   protocol bump. The anti-example is WireGuard, with its hardcoded
   ed25519. Regional and national algorithm standards exist (in
   particular, several Russian and Chinese ones); we support them as
   far as practical — at the TLS level through its built-in
   negotiation, and at the protocol-primitive level by never binding
   hard to specific ciphers and hashes (ciphersuites are welcome). If
   two nodes share no supported algorithms, the connection does not
   happen — that is understood and accepted behavior.
5. **Connection speed.** Maximize throughput wherever possible. A
   direct connection must be comparable to link speed (hardware-offload
   mechanisms may be provided in the future).

## Non-goals

1. **Not a censorship-circumvention system.** That is a separate body
   of work and demands a differently shaped protocol — see I2P:
   independent implementations, crypto agility, serious
   resistance-to-discovery work, floodfill, garlic routing.
2. **Not anonymity.** We deliberately provide no anonymity mechanisms —
   their tradeoff is slow tunnel setup and low throughput. For
   anonymity use I2P or similar systems.

---

## Audit (state of the stack against the principles, 2026-11-19)

| Principle | Status | Known gaps |
|---|---|---|
| 1 Universal connectivity | Partial | Symmetric-NAT pair with no live relay = no path (degradation by design); relay is depth-1 only (multi-hop in spec §12 follow-ups); STUN server-reflexive addresses on the follow-up list. |
| 2 Infrastructure independence | Met | dsrv speaks open h1/h3; origins optional (DHT+PX+mDNS work without any); multi-tenant by design; deploy = cargo build + CLI (smoke scripts prove it). |
| 3 Topology independence | Met (core) | Crypto-ID is a self-claimed, signature-proved address; realm keyspace (plan 9) finds a group with no addresses at all. meshveil `prefixes` is application-layer (VPN overlay), not substrate. |
| 4 Algorithm neutrality | **Landed** (2026-11-20) | Cite profile table = single length authority; `CryptoId` enum (PqV1 + Gost2012 behind `gost`); `required_entries(family)`; GOST R 34.10-2012-256 (RFC 7091/7836) as first passenger; Announce v3 family-tagged keys; enclave cross-family refusals pinned. Remaining: successor records (family change ⇒ successor record — own plan later); meshveil GOST members out of scope. |
| 5 Connection speed | By construction, unmeasured | Direct path is QUIC userspace, no double encryption (session TLS only); relayed path pays double encryption consciously (relay blindness). **Send-side segmentation offload is already active**: quinn-udp enables Linux UDP GSO (`UDP_SEGMENT`, kernel-version-gated) by default; Windows rides its own coalescing path — cross-platform segmentation without eBPF. Future levers: UDP GRO (receive side), eBPF sockmap/reuseport at the dsrv origin, kernel offload via eBPF where the platform has it (eBPF-for-Windows exists; quinn does not use it — its native path suffices). XDP rejected: contradicts deployability (goal 2.4). **Measured 2026-11-19** (`benches/throughput.rs`, commit `aae1dc2`): direct QUIC ~247 MiB/s, relayed e2e ~74 MiB/s loopback — direct covers gigabit-class links 2×; relay cost ≈3.3× (e2e AEAD + userspace splice), not a bottleneck for broadband-class peers. Chunks ≤60 KiB on the pipe (u16 length prefix). Hardware offload not provided (allowed "in the future"). |
| Non-goal: censorship | Respected | Closed the MASQUE question: "look like HTTP" will never be a design motivation. h1/h3 live only at the infrastructure boundary (dsrv), not for traffic shape. |
| Non-goal: anonymity | Respected | The relay knows the (A, target) pair by design; crypto-ID is stable across channels; no onion routing, deliberately. |
