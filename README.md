# Connectome

Decentralized protocol stack: peer-to-peer identity, transport, discovery,
gossip, and relay — PQ by default, no mandatory servers. Spec:
`docs/superpowers/specs/2026-10-15-connectome-v1-design.md`.

**Plan status:** `docs/superpowers/STATUS.md` (source of truth).  
Plans 1–7 landed: outbound dial, relayed pipe, relay role, PX, IPC
`dial`/`announce`.

## Crates

| Layer | Crates | Status |
|---|---|---|
| 1 | `connectome-crypto`, `connectome-frame` | done |
| 2 | `connectome-session` | done |
| 3 | `connectome-discovery` | done (codecs + mDNS + PX/DHT/dsrv codecs) |
| 4 | `connectome-gossip`, `connectome-relay` | done (`relayed::dial_via` live) |
| 5 | `connectome-node`, `connectomed`, `connectome-ffi` | done (accept, dial, PX, relay role, IPC) |
| 6 | portability (seed tiers, IPC, `platforms.md`) | done (host-verified) |
| 7 | dial + wiring | done (2026-10-24) |

## Gates

```
cargo test --workspace
cargo build -p connectome-crypto --no-default-features
cargo build -p connectome-frame --no-default-features
cargo clippy --all-targets -- -D warnings
```

## Running the daemon (v1)

```sh
cargo build --release -p connectomed

# First run creates config.toml + a "default" profile seed (0600).
./target/release/connectomed &

# Talk to it over the IPC socket:
cargo run --release -p connectomed --bin connectomectl -- status
cargo run --release -p connectomed --bin connectomectl -- topics
cargo run --release -p connectomed --bin connectomectl -- peers
cargo run --release -p connectomed --bin connectomectl -- announce
# Dial by 68-char lowercase crypto-ID hex (wire triple):
cargo run --release -p connectomed --bin connectomectl -- dial <hex>
```

Config: `~/.config/connectome/config.toml` (profile tiers, listen port,
optional `relay = true` for the relay-role bridge loop). Secrets live only
in per-profile seed files (0600 / tiered protection on load). On
SIGINT/SIGTERM the daemon persists discovery caches. Boot publishes a
signed local announce into each profile cache (for PX + dial).

**Dial path (spec §4.3):** ranked cache → direct QUIC → hole punch →
relayed pipe via `relayed::dial_via` over the target's announced relays
(one hop; `dial()` returns `DialOutcome::Direct | Relayed`, the QUIC
session table stays direct/punch for gossip, no PeerUp for relayed
targets). Crypto-ID display form is lowercase
hex of the 34-byte wire triple (68 chars).

## Platforms

See `platforms.md` (plan 6 matrix). Host Linux amd64 verified; other
targets documented, full cross-compile needs per-target C toolchains for
aws-lc-sys.
