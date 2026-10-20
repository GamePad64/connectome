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
| 5 | runtime | `connectome-node`, `connectomed`, `connectome-ffi` — this plan: v1 closed |

## Gates

```
cargo test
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
```

Config: `~/.config/connectome/config.toml` (profile tiers, listen port).
Secrets live only in per-profile seed files (0600 enforced on load).
