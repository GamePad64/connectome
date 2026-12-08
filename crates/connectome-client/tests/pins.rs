//! Mutation-pinned identity guards (spec §9). Each test must fail when
//! its guard is removed — proven in Task 7.

use connectome_client::{Client, ClientConfig, DialError, OpenError};
use std::{os::unix::fs::PermissionsExt, path::{Path, PathBuf}};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-cli-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn identity_path(dir: &Path) -> PathBuf {
    dir.join("default.key")
}

#[tokio::test]
async fn strict_permissions_refused() {
    let dir = tmpdir("perm");
    let cfg = ClientConfig { dir: dir.clone(), port: 0 };
    let _ = Client::open(cfg).await.unwrap(); // creates the file at 0600
    let p = identity_path(&dir);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = match Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await {
        Err(e) => e,
        Ok(_) => panic!("0644 identity file must refuse to open"),
    };
    assert!(matches!(err, OpenError::Seed(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn no_regeneration_on_corrupt() {
    let dir = tmpdir("corrupt");
    let _ = Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await.unwrap();
    let before = std::fs::read(identity_path(&dir)).unwrap();
    // Corrupt one DER byte, keep it 0600-loadable in permissions but
    // wrong in content.
    let mut bad = before.clone();
    bad[5] = b'X';
    std::fs::write(identity_path(&dir), &bad).unwrap();
    std::fs::set_permissions(identity_path(&dir), std::fs::Permissions::from_mode(0o600))
        .unwrap();
    let err = match Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await {
        Err(e) => e,
        Ok(_) => panic!("corrupt identity file must refuse to open"),
    };
    assert!(matches!(err, OpenError::Seed(_)), "got {err:?}");
    let after = std::fs::read(identity_path(&dir)).unwrap();
    assert_eq!(after, bad, "open must not touch (or regenerate) the file");
    assert_ne!(after, before, "the corruption is what the file holds");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn unknown_id_is_no_candidates() {
    let dir = tmpdir("nocand");
    let c = Client::open(ClientConfig { dir, port: 0 }).await.unwrap();
    let ghost = connectome_crypto::cryptoid::crypto_id(
        &connectome_crypto::signature::generate_keypair(&mut rand_core::UnwrapErr(
            getrandom::SysRng,
        ))
        .0
        .public(),
    );
    assert_eq!(c.dial(&ghost).await.err().unwrap(), DialError::NoCandidates);
    c.shutdown().await;
}

#[tokio::test]
async fn legacy_seed_file_refuses_instead_of_regenerating() {
    // I1: a pre-.key default.seed must produce a visible failure, not
    // a silently minted new identity (spec: rename to migrate).
    let dir = tmpdir("legacy");
    let first = Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await;
    eprintln!("LEGACY-DEBUG2: first open: {:?}", first.as_ref().map(|_| "ok").map_err(|e| e.to_string()));
    let _ = first.unwrap();
    // Simulate the upgrade: identity under the old name only.
    let new = identity_path(&dir);
    let old = dir.join("default.seed");
    std::fs::rename(&new, &old).unwrap();
    match Client::open(ClientConfig { dir: dir.clone(), port: 0 }).await {
        Err(OpenError::Seed(e)) => {
            assert!(e.to_string().contains("rename"), "hint required: {e}");
        }
        Err(e) => panic!("expected Seed refusal, got {e:?}"),
        Ok(_) => panic!("legacy .seed must not silently mint a new identity"),
    }
    // And the file is untouched (no new default.key appeared).
    assert!(!dir.join("default.key").exists(), "no regeneration");
    std::fs::remove_dir_all(&dir).ok();
}
