# connectome-client

A complete [connectome](../..) node inside your application's process.
Installing the app is enough: no daemon, no configuration — the user
never needs to know connectome exists (spec 2026-12-06).

```rust
use connectome_client::{Client, ClientConfig};

let client = Client::open(ClientConfig {
    dir: my_app_data_dir.clone(),
    port: 0, // ephemeral
}).await?;

let peer_id: connectome_client::HashCite = /* the peer's crypto-ID */;

// Messages (works over direct sessions and relayed pipes alike):
let mut peer = client.dial(&peer_id).await?;
peer.send(b"hello").await?;
let reply = peer.recv(256 * 1024).await?; // Ok(None) = closed

// Gossip topics (signed publish, at-least-once delivery):
let mut sub = client.subscribe("app/demo").await?;
client.publish("app/demo", b"news").await?;
let event = sub.next().await;

client.shutdown().await;
```

## Identity

The application's directory **is** its identity:

- `{dir}/default.key` — the PKCS#8 PEM identity file, created once on
  first `open` (mode 0600, strict load).
- `{dir}/discovery-cache` — the discovery cache, persisted on shutdown.

One live `Peer` per peer id: a second `dial` to the same peer takes
over the session's inbound frames, and the old `Peer`'s next call
reports the peer as closed (`recv` → `Ok(None)`, `send` → `SendError::Closed`).

The library **never regenerates** an identity. If `default.key` is
corrupt or unreadable, `Client::open` fails with `OpenError::Seed` —
back up the file, or accept the new identity a fresh directory brings.
Deleting the directory deletes the identity: peers will see a new node.

Each application keeps its own identity — peers see N applications,
not one user (spec D1). The node always runs embedded (`Mode::Embed`);
attaching to a daemon is a v2 concern.
