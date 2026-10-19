# Connectome

Decentralized protocol stack: peer-to-peer identity, transport, discovery,
gossip, and relay — PQ by default, no mandatory servers. Spec:
`docs/superpowers/specs/2026-10-15-connectome-v1-design.md`.

## Crates (v1 plan sequence)

| # | Plan | Crates |
|---|---|---|
| 1 | this | `connectome-crypto`, `connectome-frame` |
| 2 | session | `connectome-session` |
| 3 | discovery | `connectome-discovery` |
| 4 | push+relay | `connectome-gossip` (topics/events/dedup/epidemic), `connectome-relay` (control, bridges, relayed E2E) — this plan |
| 5 | runtime | `connectome-node`, `connectomed`, `connectome-ffi` |

## Gates

```
cargo test
cargo build -p connectome-crypto --no-default-features
cargo build -p connectome-frame --no-default-features
cargo clippy --all-targets -- -D warnings
```
