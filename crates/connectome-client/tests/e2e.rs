//! Two-client loopback (spec §9): dial roundtrip + gossip delivery.
//! Cache seeding only — no daemon, no discovery network. The three
//! #[doc(hidden)] helpers used here live on Client (Task 6).

use connectome_client::{Client, ClientConfig};
use connectome_discovery::Source;
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tokio::test]
async fn two_clients_dial_and_roundtrip() {
    let b = Client::open(ClientConfig { dir: tmpdir("e2e-b"), port: 0 }).await.unwrap();
    let a = Client::open(ClientConfig { dir: tmpdir("e2e-a"), port: 0 }).await.unwrap();
    let b_id = b.crypto_id();
    let a_id = a.crypto_id();

    // Seed each side with the other's signed announce at the real
    // listen addr (loopback host mapped, same as
    // connectome-node/tests/dial.rs).
    a.seed_cache(b.signed_self_announce(b.local_addr()), Source::Dht, now()).unwrap();
    b.seed_cache(a.signed_self_announce(a.local_addr()), Source::Dht, now()).unwrap();

    // A dials B; B answers with a counter-dial (same live session,
    // short-circuit inside dial) — v1 Peer handles exist on dialers
    // only (spec §10: no inbound Peer handles).
    let mut to_b = a.dial(&b_id).await.unwrap();
    let mut to_a = b.dial(&a_id).await.unwrap();

    // Roundtrip A -> B -> A.
    to_b.send(b"ping").await.unwrap();
    let got = to_a.recv(256 * 1024).await.unwrap().unwrap();
    assert_eq!(got, b"ping");
    to_a.send(b"pong").await.unwrap();
    let got = to_b.recv(256 * 1024).await.unwrap().unwrap();
    assert_eq!(got, b"pong");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn gossip_across_two_clients() {
    let a = Client::open(ClientConfig { dir: tmpdir("g-e2e-a"), port: 0 }).await.unwrap();
    let b = Client::open(ClientConfig { dir: tmpdir("g-e2e-b"), port: 0 }).await.unwrap();
    a.seed_cache(b.signed_self_announce(b.local_addr()), Source::Dht, now()).unwrap();
    b.seed_cache(a.signed_self_announce(a.local_addr()), Source::Dht, now()).unwrap();
    // Gossip rides live sessions: dial first so both PeerSources are
    // non-empty, then subscribe, then publish.
    let p = a.dial(&b.crypto_id()).await.unwrap();
    drop(p);
    let mut sub = b.subscribe("app/e2e").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    a.publish("app/e2e", b"news").await.unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(10), sub.next()).await;
    assert!(got.is_ok(), "no gossip event within 10 s");
    assert_eq!(got.unwrap().unwrap().payload, b"news");
    a.shutdown().await;
    b.shutdown().await;
}
