# Connectome

Decentralized protocol stack: peer-to-peer identity, transport, discovery,
gossip, and relay — PQ by default, no mandatory servers. Spec:
`docs/superpowers/specs/2026-10-15-connectome-v1-design.md`.

**Plan status:** `docs/superpowers/STATUS.md` (source of truth).  
Plans 1–7 landed: outbound dial, relayed pipe, relay role, PX, IPC
`dial`/`announce`. Discovery runtime landed 2026-11-09
(`connectome-runtime` + `connectome-dsrv`).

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
optional `relay = true` for the relay-role bridge loop, `[discovery]`
section below). Secrets live only in per-profile seed files (0600 /
tiered protection on load). On SIGINT/SIGTERM the daemon stops each
profile's discovery runtime — ending its tasks and persisting its
discovery cache; the publisher signs the local announce into each
cache (for PX + dial).

**Dial path (spec §4.3):** ranked cache → direct QUIC → hole punch →
relayed pipe via `relayed::dial_via` over the target's announced relays
(one hop; `dial()` returns `DialOutcome::Direct | Relayed`, the QUIC
session table stays direct/punch for gossip, no PeerUp for relayed
targets). Crypto-ID display form is lowercase
hex of the 34-byte wire triple (68 chars).

## Discovery runtime

`connectome-runtime` gives every profile a discovery engine with one
front door — `Runtime::build(cfg, Arc<ProfileRuntime>)` returns a
`(Runtime, Handle)` pair; drop the `Runtime` or call `stop()` to end
the tasks and persist the cache. The `Handle` is a clonable
publish/lookup/status surface that runs in one of three modes
(chosen at build, never switched mid-life):

- **embed** — the backends run in-process: mDNS announce/answer, PX
  refresh over live sessions, DHT overlay (leaf mode, cures via
  PX/mDNS), NAT driver (PCP → NAT-PMP → UPnP external-address feed),
  publisher re-signing the profile's own record at `ttl / 2.1`.
- **attach** — every call rides the running daemon's `discovery.*`
  IPC; build refuses by name if the socket does not answer a
  discovery probe (an old daemon without the methods is not good
  enough).
- **auto** — attach when a daemon answers, embed otherwise.

```rust
let cfg = connectome_runtime::config::RuntimeConfig::with_defaults();
let (runtime, handle) = connectome_runtime::runtime::Runtime::build(cfg, rt)?;
let hits = handle.lookup(&id, now_secs()).await?; // Vec<(Announce, Source)>
```

### `[discovery]` daemon config

The daemon builds one embed runtime per configured profile; the
**first** profile carries the host singletons (mDNS registration,
embedded origin). Config lives beside the tiers in
`~/.config/connectome/config.toml`; malformed values are named
refusals at start, never silent fallbacks:

```toml
[discovery]
mdns = true            # link-local announce/answer (default true)
px_secs = 5            # peer-exchange refresh period (default 5)
dht = true             # DHT overlay participation (default true)
nat = "auto"           # "auto" | "off" (default "auto")
dsrv_urls = [          # static origins to publish/lookup against
  "https://dsrv.example.com",
]

[discovery.origin]     # embedded dsrv origin, first profile only
bind = "127.0.0.1:8443"
transport = "h3"       # "h3" (HTTP/3 over QUIC, self-signed cert)
                       # or "http1" (plain HTTP/1.1, behind a TLS front)
```

### dsrv: the origin/client contract

dsrv is a tiny KV service that carries signed announce records —
one paragraph, the full law lives in the spec (§7): `PUT/GET
/v1/kv/<hex68>` where the path key must equal the record's
`crypto_id`; the origin verifies the signature **before** storing
(verify-before-store), keeps one record per key, last signed_at
wins; the client re-verifies on read — trust no one, not even your
own origin. Spec:
`docs/superpowers/specs/2026-11-08-discovery-runtime-design.md`.

**Cloudflare-front deployment:** run the origin with
`transport = "http1"` behind the CDN's TLS edge (h3 terminates at
the edge, the thin origin sees HTTP/1.1) and point `dsrv_urls` at
the front. The self-signed-cert h3 mode is for direct/loopback
deployments where the QUIC handshake carries its own crypto.

## Platforms

See `platforms.md` (plan 6 matrix). Host Linux amd64 verified; other
targets documented, full cross-compile needs per-target C toolchains for
aws-lc-sys.
