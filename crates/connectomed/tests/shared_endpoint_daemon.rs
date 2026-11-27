//! connectomed shared-endpoint wiring (spec §7): N profiles, ONE
//! port, one accept loop. Regression pin: a single profile through
//! the shared path behaves as before.

use connectomed::build::build_discovery;

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "ctmd-shared-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn two_profiles_one_port() {
    let dir = tempdir("two-prof");
    let mut profiles = std::collections::HashMap::new();
    profiles.insert("work".to_string(), "open".to_string());
    profiles.insert("family".to_string(), "open".to_string());
    let cfg = connectomed::config::Config {
        profiles,
        ..Default::default()
    };
    let mut runtimes = Vec::new();
    let mut shared = None;
    build_discovery(&dir, &cfg, &mut runtimes, &mut shared).unwrap();
    assert_eq!(runtimes.len(), 2);
    assert!(shared.is_some(), "the SharedEndpoint is handed out");
    // Both runtimes share one local port (one UDP socket law).
    let a = runtimes[0].1.local_addr().unwrap().port();
    let b = runtimes[1].1.local_addr().unwrap().port();
    assert_eq!(a, b, "one UDP socket for both profiles");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn single_profile_daemon_roundtrip() {
    // Review Focus 5: one profile through the shared path — same
    // shape as the old per-profile bind (one runtime, one port).
    let dir = tempdir("one-prof");
    let mut profiles = std::collections::HashMap::new();
    profiles.insert("default".to_string(), "open".to_string());
    let cfg = connectomed::config::Config {
        profiles,
        ..Default::default()
    };
    let mut runtimes = Vec::new();
    let mut shared = None;
    build_discovery(&dir, &cfg, &mut runtimes, &mut shared).unwrap();
    assert_eq!(runtimes.len(), 1);
    assert!(runtimes[0].1.local_addr().unwrap().port() > 0);
    std::fs::remove_dir_all(&dir).ok();
}
