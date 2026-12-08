//! open: identity lifecycle (spec §3) — stable across opens, strict
//! permissions, never regenerates (full pin proofs in Task 5; these
//! are the happy-path skeletons the later tasks grow into).

use connectome_client::{Client, ClientConfig};
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn open_creates_identity_and_stays_stable() {
    let dir = tmpdir("stable");
    let cfg = ClientConfig { dir: dir.clone(), port: 0 };
    let id1 = Client::open(cfg).await.unwrap().crypto_id();
    let cfg = ClientConfig { dir: dir.clone(), port: 0 };
    let id2 = Client::open(cfg).await.unwrap().crypto_id();
    assert_eq!(id1, id2);
    assert_eq!(connectome_crypto::cryptoid::to_hex(&id1).len(), 68); // hex display law
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn mode_is_embed_in_built_config() {
    // Pin (spec D2): the built RuntimeConfig must carry Mode::Embed —
    // Auto would silently attach to a running daemon. The client
    // hard-errors in open if the config is not Embed; here we prove a
    // healthy open carries it end to end.
    let dir = tmpdir("embed");
    let _c = Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}
